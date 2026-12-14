; 安装程序的附加步骤：安装后台服务、开机启动界面；卸载时删除服务，并询问是否删除密钥。
; 后台服务 ofld.exe 和命令行 ofl.exe 与界面放在同一目录，由 ofld install 注册为系统服务。
; 文字按安装程序的语言显示：简体中文（2052）或英文。ofld 的输出是 UTF-8，安装日志按系统代码页显示会乱码，
; 因此不显示其输出，只显示这里的说明。

!define OFL_SERVICE "OpenFarLink"
!define OFL_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

!macro NSIS_HOOK_PREINSTALL
  ; 升级时先停止服务，才能替换正在运行的 ofld.exe
  nsExec::Exec '"$SYSDIR\net.exe" stop ${OFL_SERVICE}'
  Pop $0
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} $LANGUAGE = 2052
    DetailPrint "正在安装并启动后台服务……"
  ${Else}
    DetailPrint "Installing and starting the background service..."
  ${EndIf}
  nsExec::Exec '"$INSTDIR\ofld.exe" install'
  Pop $0
  ${If} $0 == 0
    ${If} $LANGUAGE = 2052
      DetailPrint "后台服务已启动，并已添加 Windows 防火墙规则。"
    ${Else}
      DetailPrint "The background service is running and a Windows Firewall rule has been added."
    ${EndIf}
  ${ElseIf} $LANGUAGE = 2052
    MessageBox MB_ICONEXCLAMATION|MB_OK "后台服务安装失败（代码 $0）。$\r$\n可以稍后以管理员身份运行：$\r$\n$\"$INSTDIR\ofld.exe$\" install" /SD IDOK
  ${Else}
    MessageBox MB_ICONEXCLAMATION|MB_OK "Failed to install the background service (code $0).$\r$\nYou can run this later as administrator:$\r$\n$\"$INSTDIR\ofld.exe$\" install" /SD IDOK
  ${EndIf}
  ; 登录后在托盘中启动界面
  WriteRegStr HKLM "${OFL_RUN_KEY}" "${OFL_SERVICE}" '"$INSTDIR\${MAINBINARYNAME}.exe" --minimized'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode = 1
    ; 升级时只停止服务，新版本安装后会重新注册
    nsExec::Exec '"$SYSDIR\net.exe" stop ${OFL_SERVICE}'
    Pop $0
  ${Else}
    ${If} $LANGUAGE = 2052
      DetailPrint "正在删除后台服务……"
    ${Else}
      DetailPrint "Removing the background service..."
    ${EndIf}
    nsExec::Exec '"$INSTDIR\ofld.exe" uninstall'
    Pop $0
    DeleteRegValue HKLM "${OFL_RUN_KEY}" "${OFL_SERVICE}"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; 升级时不询问，保留密钥
  ${If} $UpdateMode <> 1
    ${If} $LANGUAGE = 2052
      StrCpy $1 "是否同时删除本机的密钥和网络数据？$\r$\n$\r$\n删除后，本机的身份随之消失，需要重新邀请才能加入网络。如果本机创建了网络且没有备份恢复短语，网络将无法再管理。"
    ${Else}
      StrCpy $1 "Also delete this device's keys and network data?$\r$\n$\r$\nThis device's identity will be lost and it will need a new invitation to rejoin. If this device created a network and its recovery phrase was not backed up, the network can no longer be managed."
    ${EndIf}
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$1" /SD IDNO IDNO keep
      ReadEnvStr $1 "ProgramData"
      ${If} $1 != ""
        RMDir /r "$1\OpenFarLink"
      ${EndIf}
    keep:
  ${EndIf}
!macroend
