#pragma once

#include "../core/detection_interface.hpp"
#include <vector>
#include <string>
#include <memory>

namespace VaporSentry {

// Shellcode detector
class ShellcodeDetector : public IDetectionModule {
public:
    ShellcodeDetector();
    ~ShellcodeDetector() override;
    
    // IDetectionModule interface implementation
    DetectionResult scan(const ProcessContext& ctx) override;
    std::string getName() const override { return "ShellcodeDetector"; }
    std::string getVersion() const override { return "1.0.0"; }
    DetectionPriority getPriority() const override { return DetectionPriority::HIGH; }
    
    void configure(const std::map<std::string, std::string>& config) override;
    bool initialize() override;
    void shutdown() override;
    
    bool isEnabled() const override { return enabled_; }
    void setEnabled(bool enabled) override { enabled_ = enabled; }

private:
    bool enabled_;
    std::map<std::string, std::string> config_;
    
    // Shellcode signature definition
    struct ShellcodeSignature {
        std::string name;
        std::vector<BYTE> pattern;
        std::string description;
        double threatLevel;  // 0-100
    };
    
    std::vector<ShellcodeSignature> signatures_;
    
    // Detection helpers
    bool detectKnownShellcode(HANDLE hProcess, const ProcessContext::MemoryInfo& memInfo);
    bool detectShellcodePatterns(HANDLE hProcess, LPVOID address, SIZE_T size);
    bool detectMetasploitPayload(HANDLE hProcess, LPVOID address, SIZE_T size);
    bool detectCobaltStrikeBeacon(HANDLE hProcess, LPVOID address, SIZE_T size);
    bool detectMeterpreter(HANDLE hProcess, LPVOID address, SIZE_T size);
    
    // Pattern matching utilities
    bool matchPattern(const BYTE* data, SIZE_T dataSize, const std::vector<BYTE>& pattern);
    bool matchSignature(const BYTE* data, SIZE_T dataSize, const ShellcodeSignature& sig);
    
    // Initialize signature database
    void initializeSignatures();
};

} // namespace VaporSentry

