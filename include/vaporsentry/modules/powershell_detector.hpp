#pragma once

#include "../core/detection_interface.hpp"
#include <string>
#include <map>
#include <vector>
#include <winevt.h>

namespace VaporSentry {

// PowerShell event record
struct PowerShellEvent {
    std::wstring commandLine;
    DWORD processId;
    DWORD parentProcessId;
    std::chrono::system_clock::time_point timestamp;
    std::map<std::string, double> features;
};

// PowerShell detector
class PowerShellDetector : public IDetectionModule {
public:
    PowerShellDetector();
    ~PowerShellDetector() override;
    
    // IDetectionModule interface implementation
    DetectionResult scan(const ProcessContext& ctx) override;
    std::string getName() const override { return "PowerShellDetector"; }
    std::string getVersion() const override { return "1.0.0"; }
    DetectionPriority getPriority() const override { return DetectionPriority::HIGH; }
    
    void configure(const std::map<std::string, std::string>& config) override;
    bool initialize() override;
    void shutdown() override;
    
    bool isEnabled() const override { return enabled_; }
    void setEnabled(bool enabled) override { enabled_ = enabled; }
    
    // PowerShell event log monitoring
    void startEventLogMonitoring();
    void stopEventLogMonitoring();
    std::vector<PowerShellEvent> getRecentEvents(int count = 100);
    
    // Threat evaluation output
    struct ThreatScore {
        double score;  // 0-100
        std::string reason;
        std::vector<std::string> indicators;
    };
    
    ThreatScore scorePowerShellCommand(const std::wstring& cmd);

private:
    bool enabled_;
    std::map<std::string, std::string> config_;
    HANDLE eventLogHandle_;
    
    // Feature extraction helpers
    struct FeatureExtractor {
        double calculateEntropy(const std::wstring& cmd);
        int countSuspiciousKeywords(const std::wstring& cmd);
        double detectObfuscation(const std::wstring& cmd);
        int countBase64Blocks(const std::wstring& cmd);
        bool hasDownloadString(const std::wstring& cmd);
        bool hasInvokeExpression(const std::wstring& cmd);
        bool hasBypassFlags(const std::wstring& cmd);
        int countLongStrings(const std::wstring& cmd);
    };
    
    FeatureExtractor extractor_;
    
    // Determine if the process is a PowerShell host
    bool isPowerShellProcess(const std::wstring& processName) const;
    
    // Rule-based scoring
    double ruleBasedScore(const std::map<std::string, double>& features) const;
};

} // namespace VaporSentry

