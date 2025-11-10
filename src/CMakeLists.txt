# VaporSentry 模組化檢測引擎源代碼

# ===== VaporSentry 模組化檢測引擎 =====

# 創建 VaporSentry 核心庫
add_library(vaporsentry_core STATIC
    vaporsentry/core/process_context.cpp
)

# 設定目標屬性
set_target_properties(vaporsentry_core PROPERTIES
    VERSION 2.0.0
)

# 包含目錄
target_include_directories(vaporsentry_core PUBLIC
    ${CMAKE_SOURCE_DIR}/include
)

# 創建 VaporSentry 檢測模組庫
add_library(vaporsentry_modules STATIC
    vaporsentry/modules/memory_injection_detector.cpp
    vaporsentry/modules/powershell_detector.cpp
    vaporsentry/modules/shellcode_detector.cpp
    vaporsentry/modules/process_behavior_detector.cpp
    vaporsentry/modules/attack_simulator.cpp
)

# 設定目標屬性
set_target_properties(vaporsentry_modules PROPERTIES
    VERSION 2.0.0
)

# 包含目錄
target_include_directories(vaporsentry_modules PUBLIC
    ${CMAKE_SOURCE_DIR}/include
)

# 鏈接核心庫
target_link_libraries(vaporsentry_modules
    vaporsentry_core
)

# 創建 VaporSentry 統一引擎庫
add_library(vaporsentry_engine STATIC
    vaporsentry/engine/unified_engine.cpp
)

# 設定目標屬性
set_target_properties(vaporsentry_engine PROPERTIES
    VERSION 2.0.0
)

# 包含目錄
target_include_directories(vaporsentry_engine PUBLIC
    ${CMAKE_SOURCE_DIR}/include
)

# 鏈接依賴
target_link_libraries(vaporsentry_engine
    vaporsentry_core
    vaporsentry_modules
)

# 創建完整的 VaporSentry 庫（方便使用）
# 注意：這是一個接口庫，實際內容由上面的庫提供
add_library(vaporsentry INTERFACE)

target_link_libraries(vaporsentry INTERFACE
    vaporsentry_core
    vaporsentry_modules
    vaporsentry_engine
)

# 鏈接Windows API庫
if(WIN32)
    target_link_libraries(vaporsentry_core
        kernel32
        user32
        psapi
    )
    
    target_link_libraries(vaporsentry_modules
        kernel32
        user32
        psapi
        advapi32
    )
    
    target_link_libraries(vaporsentry_engine
        kernel32
        user32
        psapi
    )
endif()

# 創建測試範例可執行檔
add_executable(test_example
    vaporsentry/test_example.cpp
)

# 設定測試範例屬性
set_target_properties(test_example PROPERTIES
    OUTPUT_NAME "test_example"
)

# 包含目錄
target_include_directories(test_example PRIVATE
    ${CMAKE_SOURCE_DIR}/include
)

# 鏈接庫
target_link_libraries(test_example
    vaporsentry
)

# 鏈接Windows API庫
if(WIN32)
    target_link_libraries(test_example
        kernel32
        user32
        psapi
        advapi32
    )
endif()
