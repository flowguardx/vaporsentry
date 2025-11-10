#include "vaporsentry/engine/unified_engine.hpp"
#include "vaporsentry/core/process_context.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <algorithm>
#include <numeric>
#include <sstream>
#include <tlhelp32.h>
#include <map>

namespace VaporSentry {

// EventCorrelator implementation
EventCorrelator::ThreatAssessment EventCorrelator::correlate(
    const std::vector<DetectionResult>& results) {
    
    ThreatAssessment assessment;
    
    if (results.empty()) {
        assessment.overallLevel = ThreatLevel::NONE;
        assessment.finalScore = 0.0;
        assessment.confidence = 0.0;
        assessment.summary = "No threats detected";
        return assessment;
    }
    
    // Compute weighted threat score
    assessment.finalScore = calculateWeightedScore(results);
    
    // Determine overall threat level
    assessment.overallLevel = determineOverallLevel(assessment.finalScore);
    
    // Estimate confidence based on consensus across modules
    double avgConfidence = 0.0;
    for (const auto& result : results) {
        if (result.threatLevel != ThreatLevel::NONE) {
            avgConfidence += result.confidence;
            assessment.detectedThreats.push_back(result.moduleName + ": " + result.description);
        }
    }
    if (!results.empty()) {
        assessment.confidence = avgConfidence / results.size();
    }
    
    // Produce a summary string
    assessment.summary = generateSummary(results);
    
    return assessment;
}

double EventCorrelator::calculateWeightedScore(const std::vector<DetectionResult>& results) {
    if (results.empty()) {
        return 0.0;
    }
    
    // Module weights
    std::map<std::string, double> weights = {
        {"MemoryInjectionDetector", 1.2},
        {"PowerShellDetector", 1.1},
        {"ShellcodeDetector", 1.3},
        {"ProcessBehaviorDetector", 0.9}
    };
    
    double totalScore = 0.0;
    double totalWeight = 0.0;
    
    for (const auto& result : results) {
        double weight = 1.0;
        auto it = weights.find(result.moduleName);
        if (it != weights.end()) {
            weight = it->second;
        }
        
        totalScore += result.threatScore * weight;
        totalWeight += weight;
    }
    
    if (totalWeight > 0.0) {
        return totalScore / totalWeight;
    }
    
    return 0.0;
}

ThreatLevel EventCorrelator::determineOverallLevel(double score) {
    if (score >= 80.0) {
        return ThreatLevel::CRITICAL;
    } else if (score >= 60.0) {
        return ThreatLevel::HIGH;
    } else if (score >= 40.0) {
        return ThreatLevel::MEDIUM;
    } else if (score >= 20.0) {
        return ThreatLevel::LOW;
    } else {
        return ThreatLevel::NONE;
    }
}

std::string EventCorrelator::generateSummary(const std::vector<DetectionResult>& results) {
    std::ostringstream oss;
    
    int criticalCount = 0;
    int highCount = 0;
    int mediumCount = 0;
    
    for (const auto& result : results) {
        switch (result.threatLevel) {
            case ThreatLevel::CRITICAL:
                criticalCount++;
                break;
            case ThreatLevel::HIGH:
                highCount++;
                break;
            case ThreatLevel::MEDIUM:
                mediumCount++;
                break;
            default:
                break;
        }
    }
    
    if (criticalCount > 0) {
        oss << "Critical threats: " << criticalCount << ". ";
    }
    if (highCount > 0) {
        oss << "High threats: " << highCount << ". ";
    }
    if (mediumCount > 0) {
        oss << "Medium threats: " << mediumCount << ". ";
    }
    
    if (criticalCount == 0 && highCount == 0 && mediumCount == 0) {
        oss << "No significant threats detected.";
    }
    
    return oss.str();
}

// ThreatScorer implementation
double ThreatScorer::calculate(const EventCorrelator::ThreatAssessment& assessment) {
    // Start with the correlator's final score
    double baseScore = assessment.finalScore;
    
    // Adjust based on confidence value
    double confidenceMultiplier = 0.5 + (assessment.confidence * 0.5);
    
    return baseScore * confidenceMultiplier;
}

// UnifiedDetectionEngine implementation
UnifiedDetectionEngine::UnifiedDetectionEngine() 
    : running_(false) {
    stats_ = {};
}

UnifiedDetectionEngine::~UnifiedDetectionEngine() {
    stop();
}

void UnifiedDetectionEngine::registerModule(std::unique_ptr<IDetectionModule> module) {
    if (module && module->initialize()) {
        modules_.push_back(std::move(module));
        
        // Keep modules ordered by priority
        std::sort(modules_.begin(), modules_.end(),
            [](const auto& a, const auto& b) {
                return a->getPriority() > b->getPriority();
            });
    }
}

ScanResult UnifiedDetectionEngine::scanProcess(DWORD pid) {
    ScanResult result;
    result.pid = pid;
    result.scanTime = std::chrono::system_clock::now();
    result.skipped = false;
    
    // Build process context
    ProcessContext ctx = buildProcessContext(pid);
    
    if (!ctx.processHandle || ctx.processHandle == INVALID_HANDLE_VALUE) {
        result.skipped = true;
        result.assessment.summary = "Failed to open process";
        return result;
    }
    
    // Enforce whitelist checks
    if (isWhitelisted(ctx.processName) || isWhitelisted(pid)) {
        result.skipped = true;
        result.assessment.summary = "Process whitelisted";
        ProcessContextBuilder::cleanup(ctx);
        return result;
    }
    
    result.processName = ctx.processName;
    
    // Execute detection modules concurrently
    std::vector<std::future<DetectionResult>> futures;
    
    for (auto& module : modules_) {
        if (module->isEnabled()) {
            futures.push_back(
                std::async(std::launch::async, [&module, &ctx]() {
                    return module->scan(ctx);
                })
            );
        }
    }
    
    // Collect module outputs
    for (auto& future : futures) {
        DetectionResult moduleResult = future.get();
        result.moduleResults.push_back(moduleResult);
    }
    
    // Run event correlation
    auto correlatorResult = correlator_.correlate(result.moduleResults);
    
    // Copy correlation data to scan assessment
    result.assessment.overallLevel = correlatorResult.overallLevel;
    result.assessment.finalScore = correlatorResult.finalScore;
    result.assessment.confidence = correlatorResult.confidence;
    result.assessment.detectedThreats = correlatorResult.detectedThreats;
    result.assessment.summary = correlatorResult.summary;
    
    // Calculate the final threat score
    result.finalScore = scorer_.calculate(correlatorResult);
    
    // Update engine statistics
    updateStats(result);
    
    // Store result history
    {
        std::lock_guard<std::mutex> lock(results_mutex_);
        recent_results_.push_back(result);
        
        // Trim history size if necessary
        if (recent_results_.size() > 1000) {
            recent_results_.erase(recent_results_.begin(), 
                                 recent_results_.begin() + 500);
        }
    }
    
    ProcessContextBuilder::cleanup(ctx);
    
    return result;
}

std::vector<ScanResult> UnifiedDetectionEngine::scanAllProcesses(const ScanConfig& config) {
    std::vector<ScanResult> results;
    
    // Enumerate active processes
    std::vector<DWORD> processes = getProcessList();
    
    // Sort processes by priority
    prioritizeProcesses(processes);
    
    // Enforce scan limit
    if (processes.size() > static_cast<size_t>(config.maxProcessesToScan)) {
        processes.resize(config.maxProcessesToScan);
    }
    
    // Launch scans across multiple threads
    std::vector<std::future<ScanResult>> futures;
    
    for (DWORD pid : processes) {
        futures.push_back(
            std::async(std::launch::async, [this, pid]() {
                return scanProcess(pid);
            })
        );
    }
    
    // Aggregate scan results
    for (auto& future : futures) {
        ScanResult result = future.get();
        
        // Keep only scans exceeding the minimum threshold
        if (result.finalScore >= config.minThreatScore) {
            results.push_back(result);
        }
    }
    
    return results;
}

void UnifiedDetectionEngine::configure(const ScanConfig& config) {
    config_ = config;
}

ScanConfig UnifiedDetectionEngine::getConfig() const {
    return config_;
}

bool UnifiedDetectionEngine::start() {
    if (running_) {
        return false;
    }
    
    running_ = true;
    return true;
}

void UnifiedDetectionEngine::stop() {
    running_ = false;
}

bool UnifiedDetectionEngine::isRunning() const {
    return running_;
}

std::vector<ScanResult> UnifiedDetectionEngine::getRecentResults(int count) const {
    std::lock_guard<std::mutex> lock(results_mutex_);
    
    if (recent_results_.size() <= static_cast<size_t>(count)) {
        return recent_results_;
    }
    
    return std::vector<ScanResult>(
        recent_results_.end() - count,
        recent_results_.end()
    );
}

UnifiedDetectionEngine::EngineStats UnifiedDetectionEngine::getStats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

ProcessContext UnifiedDetectionEngine::buildProcessContext(DWORD pid) {
    return ProcessContextBuilder::build(pid);
}

bool UnifiedDetectionEngine::isWhitelisted(const std::wstring& processName) const {
    for (const auto& whitelisted : config_.whitelistProcesses) {
        if (processName == whitelisted) {
            return true;
        }
    }
    return false;
}

bool UnifiedDetectionEngine::isWhitelisted(DWORD pid) const {
    for (DWORD whitelistedPid : config_.whitelistPids) {
        if (pid == whitelistedPid) {
            return true;
        }
    }
    return false;
}

std::vector<DWORD> UnifiedDetectionEngine::getProcessList() const {
    std::vector<DWORD> processes;
    
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return processes;
    }
    
    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);
    
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            processes.push_back(pe32.th32ProcessID);
        } while (Process32NextW(hSnapshot, &pe32));
    }
    
    CloseHandle(hSnapshot);
    return processes;
}

void UnifiedDetectionEngine::prioritizeProcesses(std::vector<DWORD>& processes) const {
    // Simple prioritization: system processes are treated with lower priority
    // Real implementations can apply richer heuristics
    std::sort(processes.begin(), processes.end(), [](DWORD a, DWORD b) {
        // Placeholder for advanced prioritization logic
        return a < b;
    });
}

void UnifiedDetectionEngine::updateStats(const ScanResult& result) {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    
    stats_.totalScans++;
    stats_.lastScan = std::chrono::system_clock::now();
    
    if (result.assessment.overallLevel != ThreatLevel::NONE) {
        stats_.threatsDetected++;
    }
    
    if (result.assessment.overallLevel == ThreatLevel::CRITICAL) {
        stats_.criticalThreats++;
    }
}

} // namespace VaporSentry
