# VaporSentry 使用範例

## 編譯和執行

### 1. 編譯專案

```bash
# 使用 MinGW 編譯器
cmake -B build -S . -G "MinGW Makefiles" \
  -DCMAKE_C_COMPILER="D:/llvm-mingw-20250709-msvcrt-x86_64/llvm-mingw-20250709-msvcrt-x86_64/bin/gcc.exe" \
  -DCMAKE_CXX_COMPILER="D:/llvm-mingw-20250709-msvcrt-x86_64/llvm-mingw-20250709-msvcrt-x86_64/bin/g++.exe"

cmake --build build --config Release
```

### 2. 執行測試範例

```bash
cd build/src/Release
./test_example.exe
```

## 測試範例說明

`test_example.exe` 會執行以下測試：

### 測試 1: 掃描當前進程
- 掃描當前執行的進程
- 顯示檢測結果和威脅等級

### 測試 2: 模擬攻擊
- **Shellcode 注入**：模擬 Shellcode 注入攻擊
- **Reflective DLL**：模擬 Reflective DLL 注入
- 每次攻擊後重新掃描進程以檢測攻擊

### 測試 3: 批次掃描
- 掃描系統中的多個進程
- 顯示威脅統計資訊

## 程式碼範例

### 基本使用

```cpp
#include "vaporsentry/engine/unified_engine.hpp"
#include "vaporsentry/modules/memory_injection_detector.hpp"
#include "vaporsentry/modules/powershell_detector.hpp"

using namespace VaporSentry;

// 建立引擎
UnifiedDetectionEngine engine;

// 註冊模組
engine.registerModule(std::make_unique<MemoryInjectionDetector>());
engine.registerModule(std::make_unique<PowerShellDetector>());

// 配置
ScanConfig config;
config.maxProcessesToScan = 200;
engine.configure(config);

// 啟動
engine.start();

// 掃描進程
ScanResult result = engine.scanProcess(pid);

// 停止
engine.stop();
```

### 攻擊模擬

```cpp
#include "vaporsentry/modules/attack_simulator.hpp"

using namespace VaporSentry;

AttackSimulator simulator;


// 模擬 Shellcode 注入
simulator.simulateAttack(AttackType::SHELLCODE_INJECTION);
```

## 輸出說明

測試範例會輸出：

1. **掃描結果**：包含進程 ID、名稱、威脅分數和等級
2. **模組檢測結果**：各個檢測模組的詳細結果
3. **威脅統計**：整體威脅統計資訊

## 注意事項

- 某些攻擊模擬需要管理員權限
- 在生產環境中，攻擊模擬器僅用於測試目的
- 檢測結果可能因系統環境而異

