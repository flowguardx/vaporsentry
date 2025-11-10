#pragma once

#include "../core/detection_interface.hpp"
#include "../modules/memory_injection_detector.hpp"
#include "../modules/powershell_detector.hpp"
#include "../modules/shellcode_detector.hpp"
#include "../modules/process_behavior_detector.hpp"
#include <vector>
#include <memory>
#include <mutex>
#include <thread>
#include <atomic>
#include <future>

namespace VaporSentry {

// Event correlation analyzer
class EventCorrelator {
public:
    struct ThreatAssessment {
        ThreatLevel overallLevel;
        double finalScore;  // 0-100
        double confidence;
        std::vector<std::string> detectedThreats;
        std::string summary;
    };
    
    ThreatAssessment correlate(const std::vector<DetectionResult>& results);
    
private:
    double calculateWeightedScore(const std::vector<DetectionResult>& results);
    ThreatLevel determineOverallLevel(double score);
    std::string generateSummary(const std::vector<DetectionResult>& results);
};

// Threat scoring helper
class ThreatScorer {
public:
    double calculate(const EventCorrelator::ThreatAssessment& assessment);
    
private:
    double applyModuleWeights(const std::vector<DetectionResult>& results);
};

// Unified detection engine
class UnifiedDetectionEngine {
public:
    UnifiedDetectionEngine();
    ~UnifiedDetectionEngine();
    
    // Register detection module
    void registerModule(std::unique_ptr<IDetectionModule> module);
    
    // Run a scan
    ScanResult scanProcess(DWORD pid);
    
    // Scan all processes
    std::vector<ScanResult> scanAllProcesses(const ScanConfig& config);
    
    // Configuration
    void configure(const ScanConfig& config);
    ScanConfig getConfig() const;
    
    // Lifecycle control
    bool start();
    void stop();
    bool isRunning() const;
    
    // Retrieve results
    std::vector<ScanResult> getRecentResults(int count = 100) const;
    
    // Statistics
    struct EngineStats {
        uint64_t totalScans;
        uint64_t threatsDetected;
        uint64_t criticalThreats;
        std::chrono::system_clock::time_point lastScan;
    };
    
    EngineStats getStats() const;

private:
    std::vector<std::unique_ptr<IDetectionModule>> modules_;
    EventCorrelator correlator_;
    ThreatScorer scorer_;
    ScanConfig config_;
    
    std::atomic<bool> running_;
    mutable std::mutex results_mutex_;
    std::vector<ScanResult> recent_results_;
    
    EngineStats stats_;
    mutable std::mutex stats_mutex_;
    
    // Helper functions
    ProcessContext buildProcessContext(DWORD pid);
    bool isWhitelisted(const std::wstring& processName) const;
    bool isWhitelisted(DWORD pid) const;
    std::vector<DWORD> getProcessList() const;
    void prioritizeProcesses(std::vector<DWORD>& processes) const;
    void updateStats(const ScanResult& result);
};

} // namespace VaporSentry
