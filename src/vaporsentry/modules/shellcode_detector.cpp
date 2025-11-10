#include "vaporsentry/modules/shellcode_detector.hpp"
#include "vaporsentry/core/process_context.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <algorithm>
#include <cstring>
#include <map>

namespace VaporSentry {

ShellcodeDetector::ShellcodeDetector() 
    : enabled_(true) {
}

ShellcodeDetector::~ShellcodeDetector() {
    shutdown();
}

bool ShellcodeDetector::initialize() {
    initializeSignatures();
    
    if (config_.find("enable_deep_scan") == config_.end()) {
        config_["enable_deep_scan"] = "true";
    }
    
    return true;
}

void ShellcodeDetector::shutdown() {
    signatures_.clear();
}

void ShellcodeDetector::configure(const std::map<std::string, std::string>& config) {
    config_ = config;
}

DetectionResult ShellcodeDetector::scan(const ProcessContext& ctx) {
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
    
    // Inspect for known shellcode patterns
    bool detected = detectKnownShellcode(ctx.processHandle, ctx.memoryInfo);
    
    if (detected) {
        result.threatLevel = ThreatLevel::CRITICAL;
        result.confidence = 0.95;
        result.threatScore = 90.0;
        result.description = "Detected known shellcode pattern in process memory";
        result.attackType = "SHELLCODE_INJECTION";
        result.details["shellcode_detected"] = "true";
    }
    
    return result;
}

bool ShellcodeDetector::detectKnownShellcode(HANDLE hProcess, const ProcessContext::MemoryInfo& memInfo) {
    // Iterate over suspicious executable regions
    for (LPVOID region : memInfo.suspiciousRegions) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQueryEx(hProcess, region, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_COMMIT && 
                (mbi.Protect & PAGE_EXECUTE_READ || mbi.Protect & PAGE_EXECUTE_READWRITE)) {
                
                // Read the memory contents into a buffer
                SIZE_T sizeToRead = std::min(mbi.RegionSize, (SIZE_T)8192);  // Cap the read size
                std::vector<BYTE> buffer(sizeToRead);
                SIZE_T bytesRead;
                
                if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), sizeToRead, &bytesRead)) {
                    // Evaluate specific shellcode heuristics
                    if (detectMetasploitPayload(hProcess, mbi.BaseAddress, bytesRead) ||
                        detectCobaltStrikeBeacon(hProcess, mbi.BaseAddress, bytesRead) ||
                        detectMeterpreter(hProcess, mbi.BaseAddress, bytesRead)) {
                        return true;
                    }
                    
                    // Compare against signature database
                    for (const auto& sig : signatures_) {
                        if (matchSignature(buffer.data(), bytesRead, sig)) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    
    return false;
}

bool ShellcodeDetector::detectMetasploitPayload(HANDLE hProcess, LPVOID address, SIZE_T size) {
    // Metasploit payload characteristics
    // Often starts with an MZ header and known strings
    if (size < 2) {
        return false;
    }
    
    BYTE buffer[1024];
    SIZE_T bytesRead;
    if (!ReadProcessMemory(hProcess, address, buffer, std::min(size, (SIZE_T)1024), &bytesRead)) {
        return false;
    }
    
    // Check for an MZ signature (PE header)
    if (bytesRead >= 2 && buffer[0] == 0x4D && buffer[1] == 0x5A) {
        // search for Metasploit-specific markers
        std::string data(reinterpret_cast<const char*>(buffer), bytesRead);
        if (data.find("ReflectiveLoader") != std::string::npos ||
            data.find("metsrv") != std::string::npos) {
            return true;
        }
    }
    
    return false;
}

bool ShellcodeDetector::detectCobaltStrikeBeacon(HANDLE hProcess, LPVOID address, SIZE_T size) {
    // Cobalt Strike beacon characteristics
    // Commonly contains recognizable string patterns
    if (size < 16) {
        return false;
    }
    
    BYTE buffer[2048];
    SIZE_T bytesRead;
    if (!ReadProcessMemory(hProcess, address, buffer, std::min(size, (SIZE_T)2048), &bytesRead)) {
        return false;
    }
    
    // Look for beacon strings
    std::string data(reinterpret_cast<const char*>(buffer), bytesRead);
    
    // Typical indicators
    if (data.find("beacon") != std::string::npos ||
        data.find("MSSE") != std::string::npos ||
        data.find("beacon.dll") != std::string::npos) {
        return true;
    }
    
    // Inspect for characteristic instruction sequences
    // Cobalt Strike frequently embeds predictable opcode sequences
    for (size_t i = 0; i < bytesRead - 8; i++) {
        // Recognize common shellcode prologue
        if (buffer[i] == 0xFC && buffer[i+1] == 0x48) {  // CLD; MOV
            return true;
        }
    }
    
    return false;
}

bool ShellcodeDetector::detectMeterpreter(HANDLE hProcess, LPVOID address, SIZE_T size) {
    // Meterpreter payload characteristics
    if (size < 16) {
        return false;
    }
    
    BYTE buffer[1024];
    SIZE_T bytesRead;
    if (!ReadProcessMemory(hProcess, address, buffer, std::min(size, (SIZE_T)1024), &bytesRead)) {
        return false;
    }
    
    std::string data(reinterpret_cast<const char*>(buffer), bytesRead);
    
    // Known Meterpreter strings
    if (data.find("metsrv") != std::string::npos ||
        data.find("ReflectiveLoader") != std::string::npos ||
        data.find("meterpreter") != std::string::npos) {
        return true;
    }
    
    return false;
}

bool ShellcodeDetector::matchPattern(const BYTE* data, SIZE_T dataSize, const std::vector<BYTE>& pattern) {
    if (pattern.empty() || dataSize < pattern.size()) {
        return false;
    }
    
    for (size_t i = 0; i <= dataSize - pattern.size(); i++) {
        if (std::memcmp(data + i, pattern.data(), pattern.size()) == 0) {
            return true;
        }
    }
    
    return false;
}

bool ShellcodeDetector::matchSignature(const BYTE* data, SIZE_T dataSize, const ShellcodeSignature& sig) {
    return matchPattern(data, dataSize, sig.pattern);
}

void ShellcodeDetector::initializeSignatures() {
    // Seed built-in shellcode signatures
    
    // Cobalt Strike beacon signature
    ShellcodeSignature csBeacon;
    csBeacon.name = "CobaltStrike_Beacon";
    csBeacon.description = "Cobalt Strike Beacon payload";
    csBeacon.threatLevel = 95.0;
    // Minimal pattern; production systems should expand this
    csBeacon.pattern = {0x4D, 0x5A, 0x90, 0x00};  // MZ header
    signatures_.push_back(csBeacon);
    
    // Metasploit Meterpreter signature
    ShellcodeSignature meterpreter;
    meterpreter.name = "Meterpreter_Payload";
    meterpreter.description = "Metasploit Meterpreter payload";
    meterpreter.threatLevel = 90.0;
    meterpreter.pattern = {0xFC, 0x48};  // CLD; MOV (common shellcode prologue)
    signatures_.push_back(meterpreter);
    
    // Additional signatures can be appended here
}

} // namespace VaporSentry

