@echo off
setlocal EnableExtensions
chcp 65001 >nul

set "ROOT=%~dp0"
set "SCRIPT_PATH=%~f0"
set "SCRIPT_NAME=%~nx0"
set "RUNTIME_EXE=%ProgramData%\AntigravityKeepalive\antigravity-keepalive.exe"
set "ACTION=%~1"
set "NEED_PAUSE=0"
set "IS_ELEVATED=0"
set "LOG_OUT="
set "ENV_FILE="

:parse_args
shift /1
if "%~1"=="" goto :args_done
if /i "%~1"=="--pause" set "NEED_PAUSE=1" & goto :parse_args
if /i "%~1"=="--elevated" set "IS_ELEVATED=1" & goto :parse_args
if /i "%~1"=="--log" (
    set "LOG_OUT=%~2"
    shift /1
    goto :parse_args
)
if /i "%~1"=="--env" (
    set "ENV_FILE=%~2"
    shift /1
    goto :parse_args
)
goto :parse_args

:args_done
if defined ENV_FILE call :load_env_file
if "%ACTION%"=="" (
    set "NEED_PAUSE=1"
    call :show_menu
    if errorlevel 1 exit /b 0
)

if /i "%ACTION%"=="start" goto :need_admin
if /i "%ACTION%"=="stop" goto :need_admin
if /i "%ACTION%"=="restart" goto :need_admin
if /i "%ACTION%"=="status" goto :run_action
if /i "%ACTION%"=="probe" goto :run_action

echo [antigravity-keepalive] 用法: %SCRIPT_NAME% [start^|stop^|restart^|status^|probe]
call :maybe_pause
exit /b 2

:show_menu
echo ============================================================
echo   Antigravity Keepalive Gateway ^(Go^)
echo ============================================================
if exist "%RUNTIME_EXE%" (
    "%RUNTIME_EXE%" status
) else (
    echo   当前状态: 未部署 ^(%RUNTIME_EXE% 不存在^)
)
echo.
echo   [1] 启动 / 更新网关 ^(Start / Update^)
echo   [2] 停止并卸载网关 ^(Stop / Uninstall^)
echo   [3] 强制重启网关   ^(Restart^)
echo   [4] 查看详细状态   ^(Status^)
echo   [5] 端到端探测     ^(Status + Probe^)
echo   [0] 退出           ^(Exit^)
echo.
set "CHOICE="
set /p "CHOICE=请选择操作 [1/2/3/4/5/0]: "
if "%CHOICE%"=="1" set "ACTION=start" & exit /b 0
if "%CHOICE%"=="2" set "ACTION=stop" & exit /b 0
if "%CHOICE%"=="3" set "ACTION=restart" & exit /b 0
if "%CHOICE%"=="4" set "ACTION=status" & exit /b 0
if "%CHOICE%"=="5" set "ACTION=probe" & exit /b 0
if "%CHOICE%"=="0" exit /b 1
echo [antigravity-keepalive] 无效选项: %CHOICE%
pause
exit /b 1

:need_admin
call :check_admin
if not errorlevel 1 goto :run_action
if "%IS_ELEVATED%"=="1" (
    echo [antigravity-keepalive] 失败: 管理员权限校验未通过，请右键以管理员身份运行。
    call :maybe_pause
    exit /b 1
)
echo [antigravity-keepalive] 操作 "%ACTION%" 需要管理员权限，正在请求 UAC 提权...
set "AGY_ELEV_SCRIPT=%SCRIPT_PATH%"
set "AGY_ELEV_ACTION=%ACTION%"
set "AGY_ELEV_ENV=%TEMP%\antigravity-keepalive-env-%RANDOM%%RANDOM%.env"
if "%NEED_PAUSE%"=="1" goto :elevate_interactive
set "AGY_ELEV_LOG=%TEMP%\antigravity-keepalive-elev-%RANDOM%%RANDOM%.log"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $keys=@('AGY_KEEPALIVE_PORT','AGY_KEEPALIVE_UPSTREAM','AGY_KEEPALIVE_UPSTREAM_PORT','AGY_KEEPALIVE_PING_SEC','AGY_KEEPALIVE_PING_TIMEOUT_SEC','AGY_KEEPALIVE_IDLE_SEC'); $lines=@(); foreach($k in $keys){ $v=[Environment]::GetEnvironmentVariable($k); if(-not [string]::IsNullOrWhiteSpace($v) -and $v.IndexOf($q) -lt 0 -and $v.IndexOf([char]13) -lt 0 -and $v.IndexOf([char]10) -lt 0){ $lines += ($k + '=' + $v.Trim()) } }; $envArg=''; if($lines.Count -gt 0){ [System.IO.File]::WriteAllLines($env:AGY_ELEV_ENV,$lines,[System.Text.UTF8Encoding]::new($false)); $envArg=' --env ' + $q + $env:AGY_ELEV_ENV + $q }; try { $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', ($q + $q + $env:AGY_ELEV_SCRIPT + $q + ' ' + $env:AGY_ELEV_ACTION + ' --elevated' + $envArg + ' --log ' + $q + $env:AGY_ELEV_LOG + $q + $q) -Verb RunAs -PassThru -Wait; exit $p.ExitCode } catch { Write-Host '[antigravity-keepalive] 已取消管理员授权或提权失败'; exit 1 }"
set "ELEV_RC=%errorlevel%"
if exist "%AGY_ELEV_ENV%" del /f /q "%AGY_ELEV_ENV%" >nul 2>&1
if exist "%AGY_ELEV_LOG%" (
    type "%AGY_ELEV_LOG%"
    del /f /q "%AGY_ELEV_LOG%" >nul 2>&1
)
exit /b %ELEV_RC%

:elevate_interactive
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; $keys=@('AGY_KEEPALIVE_PORT','AGY_KEEPALIVE_UPSTREAM','AGY_KEEPALIVE_UPSTREAM_PORT','AGY_KEEPALIVE_PING_SEC','AGY_KEEPALIVE_PING_TIMEOUT_SEC','AGY_KEEPALIVE_IDLE_SEC'); $lines=@(); foreach($k in $keys){ $v=[Environment]::GetEnvironmentVariable($k); if(-not [string]::IsNullOrWhiteSpace($v) -and $v.IndexOf($q) -lt 0 -and $v.IndexOf([char]13) -lt 0 -and $v.IndexOf([char]10) -lt 0){ $lines += ($k + '=' + $v.Trim()) } }; $envArg=''; if($lines.Count -gt 0){ [System.IO.File]::WriteAllLines($env:AGY_ELEV_ENV,$lines,[System.Text.UTF8Encoding]::new($false)); $envArg=' --env ' + $q + $env:AGY_ELEV_ENV + $q }; try { Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', ($q + $q + $env:AGY_ELEV_SCRIPT + $q + ' ' + $env:AGY_ELEV_ACTION + ' --elevated --pause' + $envArg + $q) -Verb RunAs } catch { Write-Host '[antigravity-keepalive] 已取消管理员授权或提权失败'; exit 1 }"
set "ELEV_RC=%errorlevel%"
if not "%ELEV_RC%"=="0" (
    if exist "%AGY_ELEV_ENV%" del /f /q "%AGY_ELEV_ENV%" >nul 2>&1
    pause
)
exit /b %ELEV_RC%

:check_admin
fltmc >nul 2>&1
if not errorlevel 1 exit /b 0
whoami /groups 2>nul | findstr /c:"S-1-16-12288" /c:"S-1-16-16384" >nul 2>&1
exit /b %errorlevel%

:load_env_file
if not exist "%ENV_FILE%" exit /b 0
for /f "usebackq tokens=1,* delims==" %%A in ("%ENV_FILE%") do (
    if /i "%%A"=="AGY_KEEPALIVE_PORT" set "AGY_KEEPALIVE_PORT=%%B"
    if /i "%%A"=="AGY_KEEPALIVE_UPSTREAM" set "AGY_KEEPALIVE_UPSTREAM=%%B"
    if /i "%%A"=="AGY_KEEPALIVE_UPSTREAM_PORT" set "AGY_KEEPALIVE_UPSTREAM_PORT=%%B"
    if /i "%%A"=="AGY_KEEPALIVE_PING_SEC" set "AGY_KEEPALIVE_PING_SEC=%%B"
    if /i "%%A"=="AGY_KEEPALIVE_PING_TIMEOUT_SEC" set "AGY_KEEPALIVE_PING_TIMEOUT_SEC=%%B"
    if /i "%%A"=="AGY_KEEPALIVE_IDLE_SEC" set "AGY_KEEPALIVE_IDLE_SEC=%%B"
)
del /f /q "%ENV_FILE%" >nul 2>&1
exit /b 0

:run_action
if defined LOG_OUT goto :run_action_logged
call :exec_action
set "EXIT_CODE=%errorlevel%"
goto :finish

:run_action_logged
call :exec_action > "%LOG_OUT%" 2>&1
set "EXIT_CODE=%errorlevel%"
goto :finish

:exec_action
set "TMP_EXE="

rem stop / status / probe: prefer deployed binary directly (no Go toolchain required)
if /i "%ACTION%"=="stop" if exist "%RUNTIME_EXE%" goto :run_deployed
if /i "%ACTION%"=="status" if exist "%RUNTIME_EXE%" goto :run_deployed
if /i "%ACTION%"=="probe" if exist "%RUNTIME_EXE%" goto :run_deployed_probe

rem Locate Go compiler for building latest source
set "GO_BIN="
where go.exe >nul 2>&1
if not errorlevel 1 set "GO_BIN=go.exe"
if not defined GO_BIN if exist "C:\Program Files\Go\bin\go.exe" set "GO_BIN=C:\Program Files\Go\bin\go.exe"
if not defined GO_BIN if exist "%LOCALAPPDATA%\Programs\Go\bin\go.exe" set "GO_BIN=%LOCALAPPDATA%\Programs\Go\bin\go.exe"

if not defined GO_BIN goto :no_go_fallback

set "TMP_EXE=%TEMP%\antigravity-keepalive-%RANDOM%%RANDOM%.exe"
echo [antigravity-keepalive] 正在编译 Go 网关...
pushd "%ROOT%" >nul
"%GO_BIN%" build -trimpath -ldflags="-s -w" -o "%TMP_EXE%" .
set "BUILD_ERR=%errorlevel%"
popd >nul
if not "%BUILD_ERR%"=="0" (
    echo [antigravity-keepalive] 失败: Go 编译出错 ^(exit %BUILD_ERR%^)
    if exist "%TMP_EXE%" del /f /q "%TMP_EXE%" >nul 2>&1
    exit /b %BUILD_ERR%
)

if /i "%ACTION%"=="probe" goto :run_tmp_probe
"%TMP_EXE%" %ACTION%
set "RUN_ERR=%errorlevel%"
if exist "%TMP_EXE%" del /f /q "%TMP_EXE%" >nul 2>&1
exit /b %RUN_ERR%

:run_tmp_probe
"%TMP_EXE%" status -probe
set "RUN_ERR=%errorlevel%"
if exist "%TMP_EXE%" del /f /q "%TMP_EXE%" >nul 2>&1
exit /b %RUN_ERR%

:run_deployed
"%RUNTIME_EXE%" %ACTION%
exit /b %errorlevel%

:run_deployed_probe
"%RUNTIME_EXE%" status -probe
exit /b %errorlevel%

:no_go_fallback
if exist "%RUNTIME_EXE%" (
    echo [antigravity-keepalive] 未找到 Go 编译器，复用已部署的二进制执行 %ACTION%...
    goto :run_deployed
)
echo [antigravity-keepalive] 失败: 未找到 Go 编译器，请先安装 Go 1.24+ ^(https://go.dev/dl/^)
exit /b 1

:finish
call :maybe_pause
exit /b %EXIT_CODE%

:maybe_pause
if "%NEED_PAUSE%"=="1" (
    echo.
    pause
)
exit /b 0
