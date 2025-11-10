#pragma once

#include "../core/detection_interface.hpp"
#include <memory>
#include <vector>

namespace VaporSentry {

// Memory injection detector
class MemoryInjectionDetector : public IDetectionModule {
public:
    MemoryInjectionDetector();
    ~MemoryInjectionDetector() override;
    
    // IDetectionModule interface implementation
    DetectionResult scan(const ProcessContext& ctx) override;
    std::string getName() const override { return "MemoryInjectionDetector"; }
    std::string getVersion() const override { return "2.0.0"; }
    DetectionPriority getPriority() const override { return DetectionPriority::HIGH; }
    
    void configure(const std::map<std::string, std::string>& config) override;
    bool initialize() override;
    void shutdown() override;
    
    bool isEnabled() const override { return enabled_; }
    void setEnabled(bool enabled) override { enabled_ = enabled; }
    
    // Deep scanning (advanced capability)
    struct DeepScanResult {
        bool hasProcessHollowing;
        bool hasReflectiveDLL;
        bool hasAtomBombing;
        double threatScore;
        std::vector<std::string> detectedTechniques;
    };
    
    DeepScanResult deepScan(DWORD pid);
    
    // Quick scanning (lightweight capability)
    struct QuickScanResult {
        int rwxRegionCount;
        bool hasSuspiciousMemory;
        bool hasUnmappedPE;
        double suspicionLevel;  // 0-100
    };
    
    QuickScanResult quickScan(DWORD pid);

private:
    bool enabled_;
    std::map<std::string, std::string> config_;
    
    // Detection helpers for injection techniques
    bool detectProcessHollowing(DWORD pid, HANDLE hProcess);
    bool detectReflectiveDLLInjection(HANDLE hProcess, const ProcessContext::MemoryInfo& memInfo);
    bool detectAtomBombing(DWORD pid);
    bool detectThreadHijacking(DWORD pid);
    
    // Utility functions
    bool isWhitelisted(const std::wstring& processName) const;
    double calculateThreatScore(const DeepScanResult& result) const;
};

} // namespace VaporSentry

