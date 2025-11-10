#include "vaporsentry/modules/process_behavior_detector.hpp"
#include "vaporsentry/core/process_context.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <algorithm>
#include <cmath>
#include <map>

namespace VaporSentry {

ProcessBehaviorDetector::ProcessBehaviorDetector() 
    : enabled_(true) {
}

ProcessBehaviorDetector::~ProcessBehaviorDetector() {
    shutdown();
}

bool ProcessBehaviorDetector::initialize() {
    // Initialize default configuration values
    if (config_.find("enable_network_monitoring") == config_.end()) {
        config_["enable_network_monitoring"] = "true";
    }
    
    return true;
}

void ProcessBehaviorDetector::shutdown() {
    // Placeholder for resource cleanup
}

void ProcessBehaviorDetector::configure(const std::map<std::string, std::string>& config) {
    config_ = config;
}

DetectionResult ProcessBehaviorDetector::scan(const ProcessContext& ctx) {
    DetectionResult result;
    result.moduleName = getName();
    result.processId = ctx.pid;
    result.timestamp = std::chrono::system_clock::now();
    result.threatLevel = ThreatLevel::NONE;
    result.confidence = 0.0;
    result.threatScore = 0.0;
    
    if (!enabled_) {
        return result;
    }
    
    // Run behavioral analysis
    BehaviorAnalysis analysis = analyzeBehavior(ctx);
    
    result.threatScore = analysis.anomalyScore;
    
    // Map anomaly scores to threat levels
    if (analysis.anomalyScore > 70.0) {
        result.threatLevel = ThreatLevel::HIGH;
        result.confidence = 0.75;
        result.description = "Multiple suspicious behaviors detected";
    }
    else if (analysis.anomalyScore > 50.0) {
        result.threatLevel = ThreatLevel::MEDIUM;
        result.confidence = 0.6;
        result.description = "Some suspicious behaviors detected";
    }
    else if (analysis.anomalyScore > 30.0) {
        result.threatLevel = ThreatLevel::LOW;
        result.confidence = 0.4;
        result.description = "Minor behavioral anomalies";
    }
    else {
        result.threatLevel = ThreatLevel::NONE;
        result.confidence = 0.2;
        result.description = "Normal process behavior";
    }
    
    // Attach detailed flags
    result.details["anomaly_score"] = std::to_string(analysis.anomalyScore);
    result.details["suspicious_threads"] = analysis.hasSuspiciousThreadCount ? "true" : "false";
    result.details["suspicious_handles"] = analysis.hasSuspiciousHandleCount ? "true" : "false";
    result.details["unusual_modules"] = analysis.hasUnusualModuleLoad ? "true" : "false";
    result.details["network_activity"] = analysis.hasNetworkActivity ? "true" : "false";
    
    result.attackType = "SUSPICIOUS_BEHAVIOR";
    
    return result;
}

ProcessBehaviorDetector::BehaviorAnalysis ProcessBehaviorDetector::analyzeBehavior(const ProcessContext& ctx) {
    BehaviorAnalysis analysis = {};
    double score = 0.0;
    
    // Evaluate thread count anomalies
    analysis.hasSuspiciousThreadCount = detectUnusualThreadCount(ctx);
    if (analysis.hasSuspiciousThreadCount) {
        score += 20.0;
    }
    
    // Evaluate handle usage anomalies
    analysis.hasSuspiciousHandleCount = detectUnusualHandleCount(ctx);
    if (analysis.hasSuspiciousHandleCount) {
        score += 15.0;
    }
    
    // Look for suspicious module loads
    analysis.hasUnusualModuleLoad = detectSuspiciousModules(ctx);
    if (analysis.hasUnusualModuleLoad) {
        score += 25.0;
    }
    
    // Look for unusual network activity
    analysis.hasNetworkActivity = detectUnusualNetworkActivity(ctx);
    if (analysis.hasNetworkActivity) {
        score += 20.0;
    }
    
    // Detect potential registry tampering
    analysis.hasRegistryModification = detectRegistryTampering(ctx.pid);
    if (analysis.hasRegistryModification) {
        score += 20.0;
    }
    
    analysis.anomalyScore = std::min(100.0, score);
    
    return analysis;
}

bool ProcessBehaviorDetector::detectUnusualThreadCount(const ProcessContext& ctx) {
    int threadCount = ctx.behaviorInfo.threadCount;
    
    // Flag values outside the expected envelope
    if (threadCount < baseline_.normalThreadCountMin || 
        threadCount > baseline_.normalThreadCountMax) {
        return true;
    }
    
    // Catch extreme values that could indicate thread injection
    if (threadCount > baseline_.normalThreadCountMax * 2) {
        return true;
    }
    
    return false;
}

bool ProcessBehaviorDetector::detectUnusualHandleCount(const ProcessContext& ctx) {
    int handleCount = ctx.behaviorInfo.handleCount;
    
    // Detect handle counts outside baseline thresholds
    if (handleCount < baseline_.normalHandleCountMin || 
        handleCount > baseline_.normalHandleCountMax) {
        return true;
    }
    
    // Detect unusually high handle usage
    if (handleCount > baseline_.normalHandleCountMax * 3) {
        return true;
    }
    
    return false;
}

bool ProcessBehaviorDetector::detectSuspiciousModules(const ProcessContext& ctx) {
    // Inspect modules loaded from suspicious locations
    std::vector<std::wstring> suspiciousPaths = {
        L"\\temp\\",
        L"\\appdata\\local\\temp\\",
        L"\\appdata\\roaming\\",
        L"\\users\\public\\",
        L"\\windows\\temp\\"
    };
    
    for (const auto& module : ctx.behaviorInfo.loadedModules) {
        std::wstring lowerModule = module;
        std::transform(lowerModule.begin(), lowerModule.end(), lowerModule.begin(), ::towlower);
        
        for (const auto& suspiciousPath : suspiciousPaths) {
            if (lowerModule.find(suspiciousPath) != std::wstring::npos) {
                return true;
            }
        }
        
        // Flag modules without an extension when unusually long
        if (module.find(L'.') == std::wstring::npos && module.length() > 4) {
            return true;
        }
    }
    
    return false;
}

bool ProcessBehaviorDetector::detectUnusualNetworkActivity(const ProcessContext& ctx) {
    // Determine whether network-related modules are active
    // Simplified heuristic: check network modules alongside active connections
    for (const auto& module : ctx.behaviorInfo.loadedModules) {
        std::wstring lowerModule = module;
        std::transform(lowerModule.begin(), lowerModule.end(), lowerModule.begin(), ::towlower);
        
        if (lowerModule.find(L"ws2_32.dll") != std::wstring::npos ||
            lowerModule.find(L"wininet.dll") != std::wstring::npos ||
            lowerModule.find(L"urlmon.dll") != std::wstring::npos) {
            // Confirm the process maintains live network connections
            if (!ctx.behaviorInfo.networkConnections.empty()) {
                return true;
            }
        }
    }
    
    return false;
}

bool ProcessBehaviorDetector::detectRegistryTampering(DWORD pid) {
    // Registry tampering heuristic (stub)
    // Production code should monitor registry APIs or ETW
    // Placeholder implementation
    return false;
}

} // namespace VaporSentry

