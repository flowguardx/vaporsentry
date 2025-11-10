#include "vaporsentry/modules/powershell_detector.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <regex>
#include <cmath>
#include <algorithm>
#include <sstream>
#include <cwctype>

namespace VaporSentry {

PowerShellDetector::PowerShellDetector() 
    : enabled_(true), eventLogHandle_(nullptr) {
}

PowerShellDetector::~PowerShellDetector() {
    shutdown();
}

bool PowerShellDetector::initialize() {
    // Initialize detector configuration
    if (config_.find("enable_event_log") == config_.end()) {
        config_["enable_event_log"] = "true";
    }
    if (config_.find("min_threat_score") == config_.end()) {
        config_["min_threat_score"] = "40.0";
    }
    
    // Optionally start event log monitoring
    if (config_["enable_event_log"] == "true") {
        startEventLogMonitoring();
    }
    
    return true;
}

void PowerShellDetector::shutdown() {
    stopEventLogMonitoring();
}

void PowerShellDetector::configure(const std::map<std::string, std::string>& config) {
    config_ = config;
}

DetectionResult PowerShellDetector::scan(const ProcessContext& ctx) {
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
    
    // Continue only if the target is a PowerShell host
    if (!isPowerShellProcess(ctx.processName)) {
        return result;
    }
    
    // Build the command line string to inspect
    std::wstring cmdLine = ctx.commandLine;
    if (cmdLine.empty()) {
        cmdLine = ctx.processPath;
    }
    
    // Extract behavioral features
    std::map<std::string, double> features;
    features["entropy"] = extractor_.calculateEntropy(cmdLine);
    features["suspicious_keywords"] = static_cast<double>(extractor_.countSuspiciousKeywords(cmdLine));
    features["obfuscation_level"] = extractor_.detectObfuscation(cmdLine);
    features["base64_blocks"] = static_cast<double>(extractor_.countBase64Blocks(cmdLine));
    features["has_download"] = extractor_.hasDownloadString(cmdLine) ? 1.0 : 0.0;
    features["has_iex"] = extractor_.hasInvokeExpression(cmdLine) ? 1.0 : 0.0;
    features["has_bypass"] = extractor_.hasBypassFlags(cmdLine) ? 1.0 : 0.0;
    features["long_strings"] = static_cast<double>(extractor_.countLongStrings(cmdLine));
    
    // Calculate the final threat score
    ThreatScore threatScore = scorePowerShellCommand(cmdLine);
    result.threatScore = threatScore.score;
    
    // Assign the threat level
    if (threatScore.score > 80.0) {
        result.threatLevel = ThreatLevel::CRITICAL;
        result.confidence = 0.9;
        result.description = "Critical PowerShell threat detected: " + threatScore.reason;
    }
    else if (threatScore.score > 60.0) {
        result.threatLevel = ThreatLevel::HIGH;
        result.confidence = 0.75;
        result.description = "High-risk PowerShell activity: " + threatScore.reason;
    }
    else if (threatScore.score > 40.0) {
        result.threatLevel = ThreatLevel::MEDIUM;
        result.confidence = 0.6;
        result.description = "Suspicious PowerShell activity: " + threatScore.reason;
    }
    else {
        result.threatLevel = ThreatLevel::LOW;
        result.confidence = 0.4;
        result.description = "Low-risk PowerShell activity";
    }
    
    // Populate detail fields
    result.details["command_line"] = WStringToString(cmdLine);
    result.details["entropy"] = std::to_string(features["entropy"]);
    result.details["threat_score"] = std::to_string(threatScore.score);
    result.details["reason"] = threatScore.reason;
    
    for (size_t i = 0; i < threatScore.indicators.size(); i++) {
        result.details["indicator_" + std::to_string(i)] = threatScore.indicators[i];
    }
    
    // Enrich IOC data
    if (features["has_download"] > 0) {
        // Attempt to extract URLs (simplified approach)
        std::wregex urlRegex(L"https?://[^\\s]+");
        std::wsmatch match;
        if (std::regex_search(cmdLine, match, urlRegex)) {
            std::wstring url = match.str();
            result.ioc.domains.push_back(WStringToString(url));
        }
    }
    
    result.attackType = "POWERSHELL_ATTACK";
    
    return result;
}

void PowerShellDetector::startEventLogMonitoring() {
    // Subscribe to the PowerShell event log (Event ID 4104)
    // Production implementations should rely on the Windows Event Log API
    // Placeholder only
    eventLogHandle_ = nullptr;  // TODO: store actual event handle
}

void PowerShellDetector::stopEventLogMonitoring() {
    if (eventLogHandle_) {
        // Close the event subscription handle
        eventLogHandle_ = nullptr;
    }
}

std::vector<PowerShellEvent> PowerShellDetector::getRecentEvents(int count) {
    // Retrieve recent PowerShell events from the log
    // Requires Windows Event Log API in a real environment
    return std::vector<PowerShellEvent>();
}

PowerShellDetector::ThreatScore PowerShellDetector::scorePowerShellCommand(const std::wstring& cmd) {
    ThreatScore score;
    score.score = 0.0;
    
    // Recompute core features
    std::map<std::string, double> features;
    features["entropy"] = extractor_.calculateEntropy(cmd);
    features["suspicious_keywords"] = static_cast<double>(extractor_.countSuspiciousKeywords(cmd));
    features["obfuscation_level"] = extractor_.detectObfuscation(cmd);
    features["base64_blocks"] = static_cast<double>(extractor_.countBase64Blocks(cmd));
    features["has_download"] = extractor_.hasDownloadString(cmd) ? 1.0 : 0.0;
    features["has_iex"] = extractor_.hasInvokeExpression(cmd) ? 1.0 : 0.0;
    features["has_bypass"] = extractor_.hasBypassFlags(cmd) ? 1.0 : 0.0;
    
    // Apply the rule-based scoring formula
    score.score = ruleBasedScore(features);
    
    // Construct human-readable reasoning
    if (features["entropy"] > 4.5) {
        score.indicators.push_back("High entropy detected");
        score.reason += "High entropy; ";
    }
    if (features["suspicious_keywords"] > 3) {
        score.indicators.push_back("Multiple suspicious keywords");
        score.reason += "Suspicious keywords; ";
    }
    if (features["obfuscation_level"] > 0.7) {
        score.indicators.push_back("Heavy obfuscation");
        score.reason += "Obfuscated; ";
    }
    if (features["has_download"] && features["has_iex"]) {
        score.indicators.push_back("Download and execute pattern");
        score.reason += "Download+Execute; ";
    }
    if (features["has_bypass"] > 0) {
        score.indicators.push_back("Execution policy bypass");
        score.reason += "Bypass flags; ";
    }
    
    if (score.reason.empty()) {
        score.reason = "Normal PowerShell activity";
    }
    
    return score;
}

bool PowerShellDetector::isPowerShellProcess(const std::wstring& processName) const {
    std::wstring lowerName = processName;
    std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);
    
    return lowerName == L"powershell.exe" || 
           lowerName == L"pwsh.exe" ||
           lowerName == L"powershell_ise.exe";
}

double PowerShellDetector::ruleBasedScore(const std::map<std::string, double>& features) const {
    double score = 0.0;
    
    // Entropy thresholds
    if (features.at("entropy") > 4.5) {
        score += 30.0;
    } else if (features.at("entropy") > 3.5) {
        score += 15.0;
    }
    
    // Suspicious keyword counts
    if (features.at("suspicious_keywords") > 3) {
        score += 25.0;
    } else if (features.at("suspicious_keywords") > 1) {
        score += 10.0;
    }
    
    // Obfuscation severity
    if (features.at("obfuscation_level") > 0.7) {
        score += 35.0;
    } else if (features.at("obfuscation_level") > 0.4) {
        score += 20.0;
    }
    
    // Base64 usage
    if (features.at("base64_blocks") > 0) {
        score += 15.0;
    }
    
    // Download-and-execute pattern
    if (features.at("has_download") && features.at("has_iex")) {
        score += 40.0;
    } else if (features.at("has_download")) {
        score += 20.0;
    } else if (features.at("has_iex")) {
        score += 15.0;
    }
    
    // Execution policy bypass
    if (features.at("has_bypass") > 0) {
        score += 25.0;
    }
    
    return std::min(100.0, score);
}

// FeatureExtractor implementation
double PowerShellDetector::FeatureExtractor::calculateEntropy(const std::wstring& cmd) {
    if (cmd.empty()) {
        return 0.0;
    }
    
    std::map<wchar_t, int> freq;
    for (wchar_t c : cmd) {
        freq[c]++;
    }
    
    double entropy = 0.0;
    int total = static_cast<int>(cmd.length());
    
    for (const auto& [c, count] : freq) {
        double p = static_cast<double>(count) / total;
        if (p > 0.0) {
            entropy -= p * std::log2(p);
        }
    }
    
    return entropy;
}

int PowerShellDetector::FeatureExtractor::countSuspiciousKeywords(const std::wstring& cmd) {
    std::vector<std::wstring> keywords = {
        L"-enc", L"-encodedcommand",
        L"downloadstring", L"downloadfile",
        L"invoke-expression", L"iex",
        L"invoke-webrequest", L"iwr",
        L"bypass", L"-nop", L"-w hidden",
        L"frombase64string",
        L"reflection.assembly",
        L"system.net.webclient",
        L"new-object",
        L"invoke-command",
        L"start-process",
        L"hidden",
        L"-noprofile",
        L"-noninteractive"
    };
    
    int count = 0;
    std::wstring lowerCmd = cmd;
    std::transform(lowerCmd.begin(), lowerCmd.end(), lowerCmd.begin(), ::towlower);
    
    for (const auto& keyword : keywords) {
        if (lowerCmd.find(keyword) != std::wstring::npos) {
            count++;
        }
    }
    
    return count;
}

double PowerShellDetector::FeatureExtractor::detectObfuscation(const std::wstring& cmd) {
    double obfuscationLevel = 0.0;
    
    // Detect base64 usage
    if (countBase64Blocks(cmd) > 0) {
        obfuscationLevel += 0.3;
    }
    
    // Check for high entropy
    double entropy = calculateEntropy(cmd);
    if (entropy > 4.5) {
        obfuscationLevel += 0.4;
    }
    
    // Look for lengthy segments
    if (countLongStrings(cmd) > 0) {
        obfuscationLevel += 0.2;
    }
    
    // Measure proportion of special characters
    int specialChars = 0;
    for (wchar_t c : cmd) {
        if (!iswalnum(c) && c != L' ' && c != L'-' && c != L'_') {
            specialChars++;
        }
    }
    double specialCharRatio = static_cast<double>(specialChars) / cmd.length();
    if (specialCharRatio > 0.3) {
        obfuscationLevel += 0.1;
    }
    
    return std::min(1.0, obfuscationLevel);
}

int PowerShellDetector::FeatureExtractor::countBase64Blocks(const std::wstring& cmd) {
    // Simplified Base64 detection
    // Base64 tokens tend to be long and comprised of specific characters
    std::wregex base64Regex(L"[A-Za-z0-9+/=]{20,}");
    std::wsregex_iterator iter(cmd.begin(), cmd.end(), base64Regex);
    std::wsregex_iterator end;
    
    int count = 0;
    for (; iter != end; ++iter) {
        count++;
    }
    
    return count;
}

bool PowerShellDetector::FeatureExtractor::hasDownloadString(const std::wstring& cmd) {
    std::wstring lowerCmd = cmd;
    std::transform(lowerCmd.begin(), lowerCmd.end(), lowerCmd.begin(), ::towlower);
    
    return lowerCmd.find(L"downloadstring") != std::wstring::npos ||
           lowerCmd.find(L"downloadfile") != std::wstring::npos ||
           lowerCmd.find(L"webclient") != std::wstring::npos ||
           lowerCmd.find(L"invoke-webrequest") != std::wstring::npos;
}

bool PowerShellDetector::FeatureExtractor::hasInvokeExpression(const std::wstring& cmd) {
    std::wstring lowerCmd = cmd;
    std::transform(lowerCmd.begin(), lowerCmd.end(), lowerCmd.begin(), ::towlower);
    
    return lowerCmd.find(L"invoke-expression") != std::wstring::npos ||
           lowerCmd.find(L"iex") != std::wstring::npos;
}

bool PowerShellDetector::FeatureExtractor::hasBypassFlags(const std::wstring& cmd) {
    std::wstring lowerCmd = cmd;
    std::transform(lowerCmd.begin(), lowerCmd.end(), lowerCmd.begin(), ::towlower);
    
    return lowerCmd.find(L"-bypass") != std::wstring::npos ||
           lowerCmd.find(L"-nop") != std::wstring::npos ||
           lowerCmd.find(L"-noprofile") != std::wstring::npos ||
           lowerCmd.find(L"-executionpolicy") != std::wstring::npos;
}

int PowerShellDetector::FeatureExtractor::countLongStrings(const std::wstring& cmd) {
    // Count long contiguous strings (over 100 characters without whitespace)
    int count = 0;
    int currentLength = 0;
    
    for (wchar_t c : cmd) {
        if (c != L' ' && c != L'\t' && c != L'\n' && c != L'\r') {
            currentLength++;
        } else {
            if (currentLength > 100) {
                count++;
            }
            currentLength = 0;
        }
    }
    
    if (currentLength > 100) {
        count++;
    }
    
    return count;
}

} // namespace VaporSentry

