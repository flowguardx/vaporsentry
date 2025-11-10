#pragma once

#include <windows.h>
#include <string>
#include <memory>
#include <vector>
#include <map>
#include <chrono>

namespace VaporSentry {

// Detection priority
enum class DetectionPriority {
    LOW = 0,
    MEDIUM = 1,
    HIGH = 2,
    CRITICAL = 3
};

// Threat level categories
enum class ThreatLevel {
    NONE = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

// Process context information
struct ProcessContext {
    DWORD pid;
    DWORD parentPid;
    std::wstring processName;
    std::wstring processPath;
    std::wstring commandLine;
    HANDLE processHandle;
    
    // Memory metrics
    struct MemoryInfo {
        size_t totalMemory;
        size_t executableMemory;
        int rwxRegionCount;
        std::vector<LPVOID> suspiciousRegions;
    } memoryInfo;
    
    // Behavioral metrics
    struct BehaviorInfo {
        int threadCount;
        int handleCount;
        std::vector<std::wstring> loadedModules;
        std::vector<std::wstring> networkConnections;
    } behaviorInfo;
    
    // Timestamp
    std::chrono::system_clock::time_point timestamp;
};

// IOC (Indicators of Compromise)
struct IOC {
    std::vector<std::string> fileHashes;
    std::vector<std::string> ipAddresses;
    std::vector<std::string> domains;
    std::vector<std::string> registryKeys;
    std::vector<std::string> mutexes;
    std::vector<std::string> filePaths;
};

// Detection result
struct DetectionResult {
    std::string moduleName;
    DWORD processId;
    ThreatLevel threatLevel;
    double confidence;  // 0.0 - 1.0
    std::string description;
    std::map<std::string, std::string> details;
    std::chrono::system_clock::time_point timestamp;
    IOC ioc;
    
    // Reserved attack category (for forward compatibility)
    std::string attackType;
    
    // Threat score (0-100)
    double threatScore;
};

// Scan configuration
struct ScanConfig {
    int maxProcessesToScan = 200;
    int scanIntervalMs = 5000;
    int workerThreads = 4;
    bool enableDeepScan = true;
    bool enableQuickScan = true;
    std::vector<std::wstring> whitelistProcesses;
    std::vector<DWORD> whitelistPids;
    double minThreatScore = 40.0;  // Minimum threat score threshold
};

// Scan result
struct ScanResult {
    DWORD pid;
    std::wstring processName;
    bool skipped;
    std::vector<DetectionResult> moduleResults;
    
    // Aggregated assessment
    struct ThreatAssessment {
        ThreatLevel overallLevel;
        double finalScore;  // 0-100
        double confidence;
        std::vector<std::string> detectedThreats;
        std::string summary;
    } assessment;
    
    double finalScore;
    std::chrono::system_clock::time_point scanTime;
};

// Detection module interface
class IDetectionModule {
public:
    virtual ~IDetectionModule() = default;
    
    // Execute detection scan
    virtual DetectionResult scan(const ProcessContext& ctx) = 0;
    
    // Module metadata
    virtual std::string getName() const = 0;
    virtual std::string getVersion() const = 0;
    virtual DetectionPriority getPriority() const = 0;
    
    // Configuration
    virtual void configure(const std::map<std::string, std::string>& config) = 0;
    
    // Lifecycle
    virtual bool initialize() = 0;
    virtual void shutdown() = 0;
    
    // Enable state
    virtual bool isEnabled() const = 0;
    virtual void setEnabled(bool enabled) = 0;
};

} // namespace VaporSentry

