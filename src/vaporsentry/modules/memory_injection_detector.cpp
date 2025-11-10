#include "vaporsentry/modules/memory_injection_detector.hpp"
#include "vaporsentry/core/process_context.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <algorithm>
#include <cmath>
#include <map>

namespace VaporSentry {

MemoryInjectionDetector::MemoryInjectionDetector() 
    : enabled_(true) {
}

MemoryInjectionDetector::~MemoryInjectionDetector() {
    shutdown();
}

bool MemoryInjectionDetector::initialize() {
    // Initialize default configuration

    if (config_.find("enable_deep_scan") == config_.end()) {
        config_["enable_deep_scan"] = "true";
    }
    
    return true;
}

void MemoryInjectionDetector::shutdown() {
    // Release resources (placeholder)
}

void MemoryInjectionDetector::configure(const std::map<std::string, std::string>& config) {
    config_ = config;
}

DetectionResult MemoryInjectionDetector::scan(const ProcessContext& ctx) {
    DetectionResult result;
    result.moduleName = getName();
    result.processId = ctx.pid;
    result.timestamp = std::chrono::system_clock::now();
    result.threatLevel = ThreatLevel::NONE;
    result.confidence = 0.0;
    result.threatScore = 0.0;
    
    if (!enabled_ || !ctx.processHandle || ctx.processHandle == INVALID_HANDLE_VALUE) {
        return result;
    }
    
    // Check against the module whitelist
    if (isWhitelisted(ctx.processName)) {
        result.description = "Process whitelisted";
        return result;
    }
    
    // Phase 1: quick scan
    QuickScanResult quickResult = quickScan(ctx.pid);
    
    if (quickResult.suspicionLevel < 50.0) {
        // Low risk; skip deep scanning
        result.threatLevel = ThreatLevel::LOW;
        result.confidence = 0.3;
        result.threatScore = quickResult.suspicionLevel;
        result.description = "Low suspicion level from quick scan";
        result.details["quick_scan_score"] = std::to_string(quickResult.suspicionLevel);
        return result;
    }
    
    // Phase 2: deep scan (only for suspicious processes)
    DeepScanResult deepResult = deepScan(ctx.pid);
    
    // Compute threat score
    result.threatScore = calculateThreatScore(deepResult);
    
    // Derive threat level
     if (deepResult.hasProcessHollowing || deepResult.hasReflectiveDLL) {
        result.threatLevel = ThreatLevel::HIGH;
        result.confidence = 0.85;
        result.description = "Detected process injection technique";
        if (deepResult.hasProcessHollowing) {
            result.attackType = "PROCESS_HOLLOWING";
            result.details["process_hollowing"] = "true";
        }
        if (deepResult.hasReflectiveDLL) {
            result.attackType = "REFLECTIVE_DLL_INJECTION";
            result.details["reflective_dll"] = "true";
        }
    }
    else if (result.threatScore > 60.0) {
        result.threatLevel = ThreatLevel::MEDIUM;
        result.confidence = 0.65;
        result.description = "Suspicious memory patterns detected";
    }
    else {
        result.threatLevel = ThreatLevel::LOW;
        result.confidence = 0.4;
        result.description = "Minor suspicious indicators";
    }
    
    // Record detailed findings
    result.details["threat_score"] = std::to_string(result.threatScore);
    result.details["rwx_regions"] = std::to_string(quickResult.rwxRegionCount);
    result.details["suspicious_memory"] = quickResult.hasSuspiciousMemory ? "true" : "false";
    
    for (const auto& technique : deepResult.detectedTechniques) {
        result.details["technique_" + technique] = "true";
    }
    
    return result;
}

MemoryInjectionDetector::QuickScanResult MemoryInjectionDetector::quickScan(DWORD pid) {
    QuickScanResult result = {};
    
    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        FALSE, pid
    );
    
    if (!hProcess || hProcess == INVALID_HANDLE_VALUE) {
        return result;
    }
    
    // Inspect RWX memory regions
    MEMORY_BASIC_INFORMATION mbi;
    LPVOID address = nullptr;
    int rwxCount = 0;
    bool hasSuspicious = false;
    
    while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT) {
            // Check for RWX protection
            if (mbi.Protect & PAGE_EXECUTE_READWRITE) {
                rwxCount++;
                hasSuspicious = true;
            }
            
            // Look for unmapped PE images (simplified heuristic)
            if (mbi.Type == MEM_PRIVATE && 
                (mbi.Protect & PAGE_EXECUTE_READ || mbi.Protect & PAGE_EXECUTE_READWRITE)) {
                // Read the first bytes to verify the MZ header
                BYTE header[2];
                SIZE_T bytesRead;
                if (ReadProcessMemory(hProcess, mbi.BaseAddress, header, 2, &bytesRead) &&
                    bytesRead == 2 && header[0] == 0x4D && header[1] == 0x5A) {
                    result.hasUnmappedPE = true;
                    hasSuspicious = true;
                }
            }
        }
        
        address = (LPBYTE)address + mbi.RegionSize;
    }
    
    CloseHandle(hProcess);
    
    result.rwxRegionCount = rwxCount;
    result.hasSuspiciousMemory = hasSuspicious;
    
    // Derive suspicion score
    result.suspicionLevel = 0.0;
    if (rwxCount > 0) {
        result.suspicionLevel += std::min(50.0, rwxCount * 10.0);
    }
    if (result.hasUnmappedPE) {
        result.suspicionLevel += 30.0;
    }
    
    return result;
}

MemoryInjectionDetector::DeepScanResult MemoryInjectionDetector::deepScan(DWORD pid) {
    DeepScanResult result = {};
    
    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_OPERATION,
        FALSE, pid
    );
    
    if (!hProcess || hProcess == INVALID_HANDLE_VALUE) {
        return result;
    }
    
    // Build a secondary process context snapshot
    ProcessContext ctx = ProcessContextBuilder::build(pid);
    
    
    // Evaluate other injection techniques
    result.hasProcessHollowing = detectProcessHollowing(pid, hProcess);
    result.hasReflectiveDLL = detectReflectiveDLLInjection(hProcess, ctx.memoryInfo);
    result.hasAtomBombing = detectAtomBombing(pid);
    
    // Calculate the aggregate threat score
    result.threatScore = calculateThreatScore(result);
    
    // Record detected techniques

    if (result.hasProcessHollowing) {
        result.detectedTechniques.push_back("PROCESS_HOLLOWING");
    }
    if (result.hasReflectiveDLL) {
        result.detectedTechniques.push_back("REFLECTIVE_DLL");
    }
    if (result.hasAtomBombing) {
        result.detectedTechniques.push_back("ATOM_BOMBING");
    }
    
    ProcessContextBuilder::cleanup(ctx);
    CloseHandle(hProcess);
    
    return result;
}


bool MemoryInjectionDetector::detectProcessHollowing(DWORD pid, HANDLE hProcess) {
    // Detect process hollowing
    // Check whether the process image has been replaced
    wchar_t imagePath[MAX_PATH];
    DWORD size = MAX_PATH;
    
    if (QueryFullProcessImageNameW(hProcess, 0, imagePath, &size)) {
        // Verify that the image resides in a legitimate location
        // Simplified rule: flag if the path appears suspicious
        std::wstring path(imagePath);
        std::transform(path.begin(), path.end(), path.begin(), ::towlower);
        
        // Flag binaries running from temporary or suspicious directories
        if (path.find(L"temp") != std::wstring::npos ||
            path.find(L"appdata\\local\\temp") != std::wstring::npos) {
            return true;
        }
    }
    
    return false;
}

bool MemoryInjectionDetector::detectReflectiveDLLInjection(HANDLE hProcess, const ProcessContext::MemoryInfo& memInfo) {
    // Detect reflective DLL injection
    // Search for unmapped PE images in memory
    MEMORY_BASIC_INFORMATION mbi;
    LPVOID address = nullptr;
    
    while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT && 
            mbi.Type == MEM_PRIVATE &&
            (mbi.Protect & PAGE_EXECUTE_READ || mbi.Protect & PAGE_EXECUTE_READWRITE)) {
            
            // Read the PE header
            BYTE header[64];
            SIZE_T bytesRead;
            if (ReadProcessMemory(hProcess, mbi.BaseAddress, header, 64, &bytesRead) &&
                bytesRead >= 64) {
                
                // Verify the MZ signature
                if (header[0] == 0x4D && header[1] == 0x5A) {
                    // Confirm PE header
                    DWORD peOffset = *(DWORD*)(header + 0x3C);
                    if (peOffset < mbi.RegionSize) {
                        BYTE peHeader[4];
                        LPVOID peAddr = (LPBYTE)mbi.BaseAddress + peOffset;
                        if (ReadProcessMemory(hProcess, peAddr, peHeader, 4, &bytesRead) &&
                            bytesRead == 4 &&
                            peHeader[0] == 0x50 && peHeader[1] == 0x45 &&
                            peHeader[2] == 0x00 && peHeader[3] == 0x00) {
                            return true;  // Unmapped PE located
                        }
                    }
                }
            }
        }
        
        address = (LPBYTE)address + mbi.RegionSize;
    }
    
    return false;
}

bool MemoryInjectionDetector::detectAtomBombing(DWORD pid) {
    // Atom Bombing heuristic
    // Analyze GlobalAddAtom usage patterns (not yet implemented)
    // Production code should hook APIs or leverage ETW
    (void)pid;  // Unused parameter
    return false;
}

bool MemoryInjectionDetector::detectThreadHijacking(DWORD pid) {
    // Thread hijacking heuristic
    // Intended to inspect thread context for tampering
    // Placeholder implementation
    (void)pid;  // Unused parameter
    return false;
}

bool MemoryInjectionDetector::isWhitelisted(const std::wstring& processName) const {
    // Evaluate the static whitelist
    std::vector<std::wstring> whitelist = {
        L"explorer.exe",
        L"dwm.exe",
        L"winlogon.exe",
        L"csrss.exe",
        L"services.exe"
    };
    
    std::wstring lowerName = processName;
    std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);
    
    for (const auto& whitelisted : whitelist) {
        if (lowerName == whitelisted) {
            return true;
        }
    }
    
    return false;
}

double MemoryInjectionDetector::calculateThreatScore(const DeepScanResult& result) const {
    double score = 0.0;

    if (result.hasProcessHollowing) {
        score += 35.0;
    }
    if (result.hasReflectiveDLL) {
        score += 30.0;
    }
    if (result.hasAtomBombing) {
        score += 25.0;
    }
    
    return std::min(100.0, score);
}

} // namespace VaporSentry
