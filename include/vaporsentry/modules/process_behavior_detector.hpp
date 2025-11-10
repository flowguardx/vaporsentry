#pragma once

#include "../core/detection_interface.hpp"
#include <vector>
#include <string>
#include <map>

namespace VaporSentry {

// Process behavior detector
class ProcessBehaviorDetector : public IDetectionModule {
public:
    ProcessBehaviorDetector();
    ~ProcessBehaviorDetector() override;
    
    // IDetectionModule interface implementation
    DetectionResult scan(const ProcessContext& ctx) override;
    std::string getName() const override { return "ProcessBehaviorDetector"; }
    std::string getVersion() const override { return "1.0.0"; }
    DetectionPriority getPriority() const override { return DetectionPriority::MEDIUM; }
    
    void configure(const std::map<std::string, std::string>& config) override;
    bool initialize() override;
    void shutdown() override;
    
    bool isEnabled() const override { return enabled_; }
    void setEnabled(bool enabled) override { enabled_ = enabled; }

private:
    bool enabled_;
    std::map<std::string, std::string> config_;
    
    // Behavior analysis summary
    struct BehaviorAnalysis {
        bool hasSuspiciousThreadCount;
        bool hasSuspiciousHandleCount;
        bool hasUnusualModuleLoad;
        bool hasNetworkActivity;
        bool hasRegistryModification;
        double anomalyScore;  // 0-100
    };
    
    BehaviorAnalysis analyzeBehavior(const ProcessContext& ctx);
    
    // Detection heuristics
    bool detectUnusualThreadCount(const ProcessContext& ctx);
    bool detectUnusualHandleCount(const ProcessContext& ctx);
    bool detectSuspiciousModules(const ProcessContext& ctx);
    bool detectUnusualNetworkActivity(const ProcessContext& ctx);
    bool detectRegistryTampering(DWORD pid);
    
    // Baseline thresholds for anomaly detection
    struct Baseline {
        int normalThreadCountMin = 1;
        int normalThreadCountMax = 50;
        int normalHandleCountMin = 10;
        int normalHandleCountMax = 1000;
    } baseline_;
};

} // namespace VaporSentry

