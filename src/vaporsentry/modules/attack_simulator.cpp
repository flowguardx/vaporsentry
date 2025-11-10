#include "vaporsentry/modules/attack_simulator.hpp"
#include <iostream>
#include <psapi.h>

namespace VaporSentry {

AttackSimulator::AttackSimulator() 
    : attack_successful_(false) {
}

AttackSimulator::~AttackSimulator() {
    cleanup();
}

DWORD AttackSimulator::getCurrentPid() const {
    return GetCurrentProcessId();
}

bool AttackSimulator::simulateAttack(AttackType type, DWORD targetPid) {
    attack_successful_ = false;
    attack_description_.clear();
    
    bool result = false;
    
    switch (type) {
            
        case AttackType::PROCESS_HOLLOWING:
            result = simulateProcessHollowing(targetPid);
            attack_description_ = "Process Hollowing Attack";
            break;
            
        case AttackType::REFLECTIVE_DLL:
            result = simulateReflectiveDLL();
            attack_description_ = "Reflective DLL Injection";
            break;
            
        case AttackType::SHELLCODE_INJECTION:
            result = simulateShellcodeInjection();
            attack_description_ = "Shellcode Injection";
            break;
            
        case AttackType::POWERSHELL_ATTACK:
            result = simulatePowerShellAttack();
            attack_description_ = "PowerShell Attack";
            break;
    }
    
    attack_successful_ = result;
    return result;
}

bool AttackSimulator::simulateProcessHollowing(DWORD targetPid) {
    if (targetPid == 0) {
        targetPid = GetCurrentProcessId();
    }
    
    // Open the target process
    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | 
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, targetPid
    );
    
    if (!hProcess || hProcess == INVALID_HANDLE_VALUE) {
        return false;
    }
    
    // Allocate memory in the target
    LPVOID mem = VirtualAllocEx(hProcess, nullptr, 4096, 
                                MEM_COMMIT | MEM_RESERVE, 
                                PAGE_EXECUTE_READWRITE);
    
    if (!mem) {
        CloseHandle(hProcess);
        return false;
    }
    
    // Write placeholder code
    BYTE code[] = { 0x90, 0x90, 0xC3 };  // nop, nop, ret
    SIZE_T bytesWritten;
    if (!WriteProcessMemory(hProcess, mem, code, sizeof(code), &bytesWritten)) {
        VirtualFreeEx(hProcess, mem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }
    
    CloseHandle(hProcess);
    return true;
}

bool AttackSimulator::simulateReflectiveDLL() {
    // Simulate reflective DLL injection
    // Allocate memory and write a PE signature
    LPVOID mem = allocateExecutableMemory(4096);
    if (!mem) {
        return false;
    }
    
    // Write the MZ header (beginning of a PE file)
    BYTE peHeader[] = { 0x4D, 0x5A, 0x90, 0x00 };  // MZ header
    if (!writeToMemory(mem, peHeader, sizeof(peHeader))) {
        return false;
    }
    
    return true;
}

bool AttackSimulator::simulateShellcodeInjection() {
    // Simulate shellcode injection
    LPVOID mem = allocateExecutableMemory(4096);
    if (!mem) {
        return false;
    }
    
    // Write a common shellcode pattern
    // Metasploit-style shellcode prologue
    BYTE shellcode[] = {
        0xFC, 0x48,  // CLD; MOV
        0x83, 0xE4, 0xF0,  // AND ESP, 0FFFFFFF0h
        0xE8, 0xC0, 0x00, 0x00, 0x00,  // CALL
    };
    
    if (!writeToMemory(mem, shellcode, sizeof(shellcode))) {
        return false;
    }
    
    return true;
}

bool AttackSimulator::simulatePowerShellAttack() {
    // Simulate a PowerShell-based attack
    // Build a suspicious PowerShell command
    std::wstring cmd = L"powershell.exe -enc ";
    
    // Base64-encoded command (simplified)
    std::wstring encodedCmd = L"SGVsbG8gV29ybGQ=";  // "Hello World" in Base64
    
    // Launch the PowerShell process (would be monitored in production)
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    
    std::wstring fullCmd = cmd + encodedCmd;
    wchar_t* cmdLine = new wchar_t[fullCmd.length() + 1];
    wcscpy(cmdLine, fullCmd.c_str());
    
    bool result = CreateProcessW(
        nullptr,
        cmdLine,
        nullptr,
        nullptr,
        FALSE,
        0,
        nullptr,
        nullptr,
        &si,
        &pi
    );
    
    delete[] cmdLine;
    
    if (result) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return true;
    }
    
    return false;
}

LPVOID AttackSimulator::allocateExecutableMemory(SIZE_T size) {
    LPVOID mem = VirtualAlloc(
        nullptr,
        size,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );
    
    if (mem) {
        allocated_memory_.push_back(mem);
    }
    
    return mem;
}

bool AttackSimulator::writeToMemory(LPVOID address, const void* data, SIZE_T size) {
    if (!address || !data || size == 0) {
        return false;
    }
    
    memcpy(address, data, size);
    return true;
}

void AttackSimulator::cleanup() {
    for (LPVOID mem : allocated_memory_) {
        if (mem) {
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }
    allocated_memory_.clear();
}

} // namespace VaporSentry

