// VaporSentry Test Example
// Demonstrates how to use VaporSentry detection engine and attack simulator

#include "vaporsentry/engine/unified_engine.hpp"
#include "vaporsentry/modules/memory_injection_detector.hpp"
#include "vaporsentry/modules/powershell_detector.hpp"
#include "vaporsentry/modules/shellcode_detector.hpp"
#include "vaporsentry/modules/process_behavior_detector.hpp"
#include "vaporsentry/modules/attack_simulator.hpp"
#include "vaporsentry/utils/string_utils.hpp"
#include <iostream>
#include <iomanip>
#include <thread>
#include <chrono>
#include <exception>
#include <stdexcept>

using namespace VaporSentry;

void printScanResult(const ScanResult& result) {
    std::cout << "\n=== Scan Result ===" << std::endl;
    std::cout << "Process ID: " << result.pid << std::endl;
    std::cout << "Process Name: " << WStringToString(result.processName) << std::endl;
    
    if (result.skipped) {
        std::cout << "Status: Skipped (" << result.assessment.summary << ")" << std::endl;
        return;
    }
    
    std::cout << "Final Threat Score: " << std::fixed << std::setprecision(2) 
               << result.finalScore << "/100" << std::endl;
    std::cout << "Threat Level: ";
    
    switch (result.assessment.overallLevel) {
        case ThreatLevel::CRITICAL:
            std::cout << "CRITICAL" << std::endl;
            break;
        case ThreatLevel::HIGH:
            std::cout << "HIGH" << std::endl;
            break;
        case ThreatLevel::MEDIUM:
            std::cout << "MEDIUM" << std::endl;
            break;
        case ThreatLevel::LOW:
            std::cout << "LOW" << std::endl;
            break;
        default:
            std::cout << "NONE" << std::endl;
            break;
    }
    
    std::cout << "Summary: " << result.assessment.summary << std::endl;
    
    std::cout << "\nModule Detection Results:" << std::endl;
    for (const auto& moduleResult : result.moduleResults) {
        if (moduleResult.threatLevel != ThreatLevel::NONE) {
            std::cout << "  - " << moduleResult.moduleName 
                       << ": " << moduleResult.description 
                       << " (Score: " << moduleResult.threatScore << ")" << std::endl;
        }
    }
}

int main() {
    try {
        // Set console encoding to UTF-8
        SetConsoleOutputCP(65001);
        SetConsoleCP(65001);
        
        std::cout << "=== VaporSentry Test Example ===" << std::endl;
        std::cout << "This example demonstrates attack simulation and detection\n" << std::endl;
        
        // Create unified detection engine
        std::cout << "[DEBUG] Creating unified detection engine..." << std::endl;
        UnifiedDetectionEngine engine;
        std::cout << "[DEBUG] Unified detection engine created successfully" << std::endl;
        
        // Register detection modules
        std::cout << "Registering detection modules..." << std::endl;
        
        try {
            engine.registerModule(std::make_unique<MemoryInjectionDetector>());
            std::cout << "  - MemoryInjectionDetector registered" << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Failed to register MemoryInjectionDetector: " << e.what() << std::endl;
        }
        
        try {
            engine.registerModule(std::make_unique<PowerShellDetector>());
            std::cout << "  - PowerShellDetector registered" << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Failed to register PowerShellDetector: " << e.what() << std::endl;
        }
        
        try {
            engine.registerModule(std::make_unique<ShellcodeDetector>());
            std::cout << "  - ShellcodeDetector registered" << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Failed to register ShellcodeDetector: " << e.what() << std::endl;
        }
        
        try {
            engine.registerModule(std::make_unique<ProcessBehaviorDetector>());
            std::cout << "  - ProcessBehaviorDetector registered" << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Failed to register ProcessBehaviorDetector: " << e.what() << std::endl;
        }
        
        std::cout << "[DEBUG] All modules registered" << std::endl;
        
        // Configure scan parameters
        std::cout << "[DEBUG] Configuring scan parameters..." << std::endl;
        ScanConfig config;
        config.maxProcessesToScan = 20;
        config.scanIntervalMs = 5000;
        config.minThreatScore = 30.0;
        config.whitelistProcesses = {L"explorer.exe", L"dwm.exe"};
        
        engine.configure(config);
        std::cout << "[DEBUG] Configuration completed" << std::endl;
        
        // Start engine
        std::cout << "[DEBUG] Starting engine..." << std::endl;
        if (!engine.start()) {
            std::cerr << "Failed to start detection engine" << std::endl;
            return 1;
        }
        
        std::cout << "Detection engine started\n" << std::endl;
        
        // Test 1: Scan current process
        std::cout << "=== Test 1: Scan Current Process ===" << std::endl;
        DWORD currentPid = GetCurrentProcessId();
        std::cout << "Current Process ID: " << currentPid << std::endl;
        
        try {
            ScanResult result1 = engine.scanProcess(currentPid);
            printScanResult(result1);
        } catch (const std::exception& e) {
            std::cerr << "Error scanning process: " << e.what() << std::endl;
        }
        
        // Test 2: Simulate attacks and detect
        std::cout << "\n\n=== Test 2: Simulate Attacks ===" << std::endl;
        AttackSimulator simulator;
        
        
        // Simulate Shellcode injection
        std::cout << "\nSimulating Shellcode injection attack..." << std::endl;
        try {
            if (simulator.simulateAttack(AttackType::SHELLCODE_INJECTION)) {
                std::cout << "Attack simulation successful: " 
                          << simulator.getAttackDescription() << std::endl;
                
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                
                std::cout << "\nRescanning process to detect attack..." << std::endl;
                ScanResult result3 = engine.scanProcess(currentPid);
                printScanResult(result3);
            }
        } catch (const std::exception& e) {
            std::cerr << "Shellcode attack simulation error: " << e.what() << std::endl;
        }
        
        // Simulate Reflective DLL
        std::cout << "\nSimulating Reflective DLL injection..." << std::endl;
        try {
            if (simulator.simulateAttack(AttackType::REFLECTIVE_DLL)) {
                std::cout << "Attack simulation successful: " 
                          << simulator.getAttackDescription() << std::endl;
                
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                
                std::cout << "\nRescanning process to detect attack..." << std::endl;
                ScanResult result4 = engine.scanProcess(currentPid);
                printScanResult(result4);
            }
        } catch (const std::exception& e) {
            std::cerr << "Reflective DLL attack simulation error: " << e.what() << std::endl;
        }
        
        // Test 3: Batch scan
        std::cout << "\n\n=== Test 3: Batch Scan System Processes ===" << std::endl;
        std::cout << "Scanning first " << config.maxProcessesToScan << " processes..." << std::endl;
        
        try {
            auto results = engine.scanAllProcesses(config);
            std::cout << "Scan completed! Detected " << results.size() << " suspicious processes" << std::endl;
            
            // Show high threat results
            int criticalCount = 0;
            int highCount = 0;
            
            for (const auto& result : results) {
                if (result.assessment.overallLevel == ThreatLevel::CRITICAL) {
                    criticalCount++;
                } else if (result.assessment.overallLevel == ThreatLevel::HIGH) {
                    highCount++;
                }
            }
            
            std::cout << "\nThreat Statistics:" << std::endl;
            std::cout << "  Critical threats: " << criticalCount << std::endl;
            std::cout << "  High threats: " << highCount << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Batch scan error: " << e.what() << std::endl;
        }
        
        // Show statistics
        try {
            auto stats = engine.getStats();
            std::cout << "\n=== Engine Statistics ===" << std::endl;
            std::cout << "Total scans: " << stats.totalScans << std::endl;
            std::cout << "Threats detected: " << stats.threatsDetected << std::endl;
            std::cout << "Critical threats: " << stats.criticalThreats << std::endl;
        } catch (const std::exception& e) {
            std::cerr << "Error getting statistics: " << e.what() << std::endl;
        }
        
        // Stop engine
        engine.stop();
        
        std::cout << "\nTest completed!" << std::endl;
        
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "\nException occurred: " << e.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "\nUnknown exception occurred" << std::endl;
        return 1;
    }
}
