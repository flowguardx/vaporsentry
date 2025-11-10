# VaporSentry 架構文檔

## 概述

VaporSentry 是從 RMDS (Real-Time Memory Detection System) 演化而來的 Fileless 威脅獵捕平台。它保留了 RMDS 的核心優勢（深度記憶體分析），同時擴展到更廣泛的 Fileless 攻擊檢測。

## 核心組件

### 1. 檢測引擎 (Detection Engine)

- **統一檢測介面** (`IDetectionModule`)
- **模組化設計** - 易於擴展新的檢測類型
- **並行處理** - 多線程執行檢測模組
- **事件關聯分析** - 綜合多個模組的結果

### 2. 檢測模組 (Detection Modules)

#### Memory Injection Detector
- 檢測 Process Hollowing
- 檢測 Reflective DLL Injection
- 檢測 Atom Bombing
- 兩階段掃描策略（快速掃描 + 深度掃描）

#### PowerShell Detector
- 命令列特徵分析
- 熵值計算
- 混淆檢測
- Base64 編碼檢測
- 可疑關鍵字匹配
- Windows Event Log 監控（可選）

#### Shellcode Detector
- 已知 Shellcode 簽名匹配
- Metasploit payload 檢測
- Cobalt Strike Beacon 檢測
- Meterpreter 檢測

#### Process Behavior Detector
- 執行緒數量異常檢測
- 句柄數量異常檢測
- 可疑模組載入檢測
- 網路活動檢測
- 註冊表篡改檢測

### 3. 統一引擎 (Unified Engine)

- **模組註冊系統** - 動態註冊檢測模組
- **批次掃描** - 掃描多個進程
- **白名單機制** - 跳過已知安全的進程
- **結果聚合** - 綜合所有模組的檢測結果
- **威脅評分** - 計算最終威脅分數

## 架構圖

```
VaporSentry Platform
│
├── Core Layer
│   ├── Detection Interface (IDetectionModule)
│   ├── Process Context Builder
│   └── Detection Result Types
│
├── Modules Layer
│   ├── Memory Injection Detector
│   ├── PowerShell Detector
│   ├── Shellcode Detector
│   └── Process Behavior Detector
│
├── Engine Layer
│   ├── Unified Detection Engine
│   ├── Event Correlator
│   └── Threat Scorer
│
└── Legacy Integration
    └── Memory Detection Engine (原有代碼)
```

## 使用範例

```cpp
#include "vaporsentry/engine/unified_engine.hpp"

// 建立引擎
UnifiedDetectionEngine engine;

// 註冊模組
engine.registerModule(std::make_unique<MemoryInjectionDetector>());
engine.registerModule(std::make_unique<PowerShellDetector>());

// 配置
ScanConfig config;
config.maxProcessesToScan = 200;
engine.configure(config);

// 掃描單個進程
ScanResult result = engine.scanProcess(pid);

// 或掃描所有進程
auto results = engine.scanAllProcesses(config);
```

## 與 RMDS 的差異

| 特性 | RMDS | VaporSentry |
|------|------|---------------|
| 所有 Fileless 攻擊 |
| 架構 | 單一檢測引擎 | 模組化架構 |
| 擴展性 | 難以擴展 | 易於添加新模組 |
| 效能影響 | 高 (50-200%) | 中 (5-15%) |
| 使用場景 | 深度分析 | 實時監控 + 深度分析 |

## 未來擴展

- Web UI
- REST API
- 機器學習模型整合
- 威脅情報整合
- 自動化回應系統
