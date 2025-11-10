#pragma once

#include "../core/detection_interface.hpp"
#include <windows.h>
#include <vector>
#include <string>
#include <memory>

namespace VaporSentry {

// Enumeration of simulated attack types
enum class AttackType {
    PROCESS_HOLLOWING,
    REFLECTIVE_DLL,
    SHELLCODE_INJECTION,
    POWERSHELL_ATTACK
};

// Attack simulator
class AttackSimulator {
public:
    AttackSimulator();
    ~AttackSimulator();
    
    // Simulate an attack
    bool simulateAttack(AttackType type, DWORD targetPid = 0);
    
    // Retrieve the current process ID (used for self-injection)
    DWORD getCurrentPid() const;
    
    // Check whether the attack executed successfully
    bool isAttackSuccessful() const { return attack_successful_; }
    
    // Retrieve a human-readable attack description
    std::string getAttackDescription() const { return attack_description_; }

private:
    bool attack_successful_;
    std::string attack_description_;
    
    // Simulation routines for specific attacks
    bool simulateProcessHollowing(DWORD targetPid);
    bool simulateReflectiveDLL();
    bool simulateShellcodeInjection();
    bool simulatePowerShellAttack();
    
    // Utility helpers
    LPVOID allocateExecutableMemory(SIZE_T size);
    bool writeToMemory(LPVOID address, const void* data, SIZE_T size);
    void cleanup();
    
    std::vector<LPVOID> allocated_memory_;
};

} // namespace VaporSentry

