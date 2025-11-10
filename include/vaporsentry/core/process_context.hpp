#pragma once

#include "detection_interface.hpp"
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <vector>
#include <string>

namespace VaporSentry {

// Process context builder
class ProcessContextBuilder {
public:
    static ProcessContext build(DWORD pid) {
        ProcessContext ctx;
        ctx.pid = pid;
        ctx.timestamp = std::chrono::system_clock::now();
        
        // Open the process handle
        ctx.processHandle = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_OPERATION,
            FALSE, pid
        );
        
        if (!ctx.processHandle || ctx.processHandle == INVALID_HANDLE_VALUE) {
            return ctx;
        }
        
        // Collect process information
        ctx.processName = getProcessName(pid);
        ctx.processPath = getProcessPath(pid);
        ctx.commandLine = getCommandLine(pid);
        ctx.parentPid = getParentPid(pid);
        
        // Gather memory information
        ctx.memoryInfo = getMemoryInfo(ctx.processHandle);
        
        // Gather behavioral information (pass PID to count threads correctly)
        ctx.behaviorInfo = getBehaviorInfo(ctx.processHandle, pid);
        
        return ctx;
    }
    
    static void cleanup(ProcessContext& ctx) {
        if (ctx.processHandle && ctx.processHandle != INVALID_HANDLE_VALUE) {
            CloseHandle(ctx.processHandle);
            ctx.processHandle = nullptr;
        }
    }

private:
    static std::wstring getProcessName(DWORD pid) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            return L"";
        }
        
        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);
        
        if (Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == pid) {
                    CloseHandle(hSnapshot);
                    return std::wstring(pe32.szExeFile);
                }
            } while (Process32NextW(hSnapshot, &pe32));
        }
        
        CloseHandle(hSnapshot);
        return L"";
    }
    
    static std::wstring getProcessPath(DWORD pid) {
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProcess) {
            return L"";
        }
        
        wchar_t path[MAX_PATH];
        DWORD size = MAX_PATH;
        
        if (QueryFullProcessImageNameW(hProcess, 0, path, &size)) {
            CloseHandle(hProcess);
            return std::wstring(path);
        }
        
        CloseHandle(hProcess);
        return L"";
    }
    
    static std::wstring getCommandLine(DWORD pid) {
        // Simplified implementation; production code might use NtQueryInformationProcess
        // Placeholder returns the process path
        return getProcessPath(pid);
    }
    
    static DWORD getParentPid(DWORD pid) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            return 0;
        }
        
        PROCESSENTRY32W pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32W);
        
        if (Process32FirstW(hSnapshot, &pe32)) {
            do {
                if (pe32.th32ProcessID == pid) {
                    DWORD parentPid = pe32.th32ParentProcessID;
                    CloseHandle(hSnapshot);
                    return parentPid;
                }
            } while (Process32NextW(hSnapshot, &pe32));
        }
        
        CloseHandle(hSnapshot);
        return 0;
    }
    
    static ProcessContext::MemoryInfo getMemoryInfo(HANDLE hProcess) {
        ProcessContext::MemoryInfo info = {};
        
        MEMORY_BASIC_INFORMATION mbi;
        LPVOID address = nullptr;
        int rwxCount = 0;
        
        while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi))) {
                if (mbi.State == MEM_COMMIT) {
                info.totalMemory += mbi.RegionSize;
                
                if (mbi.Protect & PAGE_EXECUTE_READWRITE || 
                    mbi.Protect & PAGE_EXECUTE_WRITECOPY) {
                    info.executableMemory += mbi.RegionSize;
                    rwxCount++;
                    
                        // Flag suspicious RWX regions
                    if (mbi.Protect & PAGE_EXECUTE_READWRITE) {
                        info.suspiciousRegions.push_back(mbi.BaseAddress);
                    }
                }
            }
            
            address = (LPBYTE)address + mbi.RegionSize;
        }
        
        info.rwxRegionCount = rwxCount;
        return info;
    }
    
    static ProcessContext::BehaviorInfo getBehaviorInfo(HANDLE hProcess, DWORD pid) {
        ProcessContext::BehaviorInfo info = {};
        
        // Count threads
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te32;
            te32.dwSize = sizeof(THREADENTRY32);
            
            if (Thread32First(hSnapshot, &te32)) {
                do {
                    if (te32.th32OwnerProcessID == pid) {
                        info.threadCount++;
                    }
                } while (Thread32Next(hSnapshot, &te32));
            }
            
            CloseHandle(hSnapshot);
        }
        
        // Collect loaded modules
        HMODULE hMods[1024];
        DWORD cbNeeded;
        if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
            for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
                wchar_t szModName[MAX_PATH];
                if (GetModuleFileNameExW(hProcess, hMods[i], szModName, MAX_PATH)) {
                    info.loadedModules.push_back(std::wstring(szModName));
                }
            }
        }
        
        return info;
    }
};

} // namespace VaporSentry
