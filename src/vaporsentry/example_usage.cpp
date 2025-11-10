// VaporSentry usage example
// Demonstrates how to use the modular detection engine

#include "vaporsentry/engine/unified_engine.hpp"
#include "vaporsentry/modules/memory_injection_detector.hpp"
#include "vaporsentry/modules/powershell_detector.hpp"
#include "vaporsentry/modules/shellcode_detector.hpp"
#include "vaporsentry/modules/process_behavior_detector.hpp"
#include <iostream>
#include <iomanip>

using namespace VaporSentry;

void printScanResult(const ScanResult& result) {
    std::wcout << L"\n=== Scan Result ===" << std::endl;
    std::wcout << L"Process ID: " << result.pid << std::endl;
    std::wcout << L"Process Name: " << result.processName << std::endl;
    
    if (result.skipped) {
        std::wcout << L"Status: Skipped (" << result.assessment.summary.c_str() << L")" << std::endl;
        return;
    }
    
    std::wcout << L"Final Threat Score: " << std::fixed << std::setprecision(2) 
               << result.finalScore << L"/100" << std::endl;
    std::wcout << L"Threat Level: ";
    
    switch (result.assessment.overallLevel) {
        case ThreatLevel::CRITICAL:
            std::wcout << L"CRITICAL (Severe)" << std::endl;
            break;
        case ThreatLevel::HIGH:
            std::wcout << L"HIGH" << std::endl;
            break;
        case ThreatLevel::MEDIUM:
            std::wcout << L"MEDIUM" << std::endl;
            break;
        case ThreatLevel::LOW:
            std::wcout << L"LOW" << std::endl;
            break;
        default:
            std::wcout << L"NONE" << std::endl;
            break;
    }
    
    std::wcout << L"Summary: " << result.assessment.summary.c_str() << std::endl;
    
    std::wcout << L"\nModule Detection Results:" << std::endl;
    for (const auto& moduleResult : result.moduleResults) {
        if (moduleResult.threatLevel != ThreatLevel::NONE) {
            std::wcout << L"  - " << moduleResult.moduleName.c_str() 
                       << L": " << moduleResult.description.c_str() 
                       << L" (Score: " << moduleResult.threatScore << L")" << std::endl;
        }
    }
}

int main() {
    std::wcout << L"=== VaporSentry Unified Detection Engine Example ===" << std::endl;
    
    // Instantiate the unified detection engine
    UnifiedDetectionEngine engine;
    
    // Register detection modules
    engine.registerModule(std::make_unique<MemoryInjectionDetector>());
    engine.registerModule(std::make_unique<PowerShellDetector>());
    engine.registerModule(std::make_unique<ShellcodeDetector>());
    engine.registerModule(std::make_unique<ProcessBehaviorDetector>());
    
    // Configure scan parameters
    ScanConfig config;
    config.maxProcessesToScan = 50;  // Scan the first 50 processes
    config.scanIntervalMs = 5000;
    config.minThreatScore = 40.0;  // Only display results with score >= 40
    config.whitelistProcesses = {L"explorer.exe", L"dwm.exe"};
    
    engine.configure(config);
    
    // Start the engine
    if (!engine.start()) {
        std::wcerr << L"Unable to start detection engine" << std::endl;
        return 1;
    }
    
    std::wcout << L"\nStarting system process scan..." << std::endl;
    
    // Execute a full system scan
    auto results = engine.scanAllProcesses(config);
    
    std::wcout << L"\nScan complete! Detected " << results.size() << L" suspicious processes" << std::endl;
    
    // Present the results
    int criticalCount = 0;
    int highCount = 0;
    
    for (const auto& result : results) {
        if (result.assessment.overallLevel == ThreatLevel::CRITICAL) {
            criticalCount++;
            printScanResult(result);
        } else if (result.assessment.overallLevel == ThreatLevel::HIGH) {
            highCount++;
            printScanResult(result);
        }
    }
    
    // Display statistics
    auto stats = engine.getStats();
    std::wcout << L"\n=== Statistics ===" << std::endl;
    std::wcout << L"Total scans: " << stats.totalScans << std::endl;
    std::wcout << L"Threat detections: " << stats.threatsDetected << std::endl;
    std::wcout << L"Critical threats: " << stats.criticalThreats << std::endl;
    
    // Stop the engine
    engine.stop();
    
    std::wcout << L"\nScan complete" << std::endl;
    
    return 0;
}
