beacons:
  status:
    - interval: 600
  win_gpo_drift:
    # 1. Windows Update: Prevent bypassing internal WSUS/Update locations
    - hive: 'HKLM'
      key: 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
      vname: 'DoNotConnectToWindowsUpdateInternetLocations'
      baseline: 1

    # 2. Security: Require Ctrl+Alt+Del for Interactive Logon
    - hive: 'HKLM'
      key: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
      vname: 'DisableCAD'
      baseline: 0

    # 3. Security: Ensure User Account Control (UAC) is Enabled
    - hive: 'HKLM'
      key: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
      vname: 'EnableLUA'
      baseline: 1

    # 4. Networking: Disable SMBv1 (Legacy Protocol)
    - hive: 'HKLM'
      key: 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
      vname: 'SMB1'
      baseline: 0

    # 5. Remote Access: Enforce Network Level Authentication (NLA) for RDP
    - hive: 'HKLM'
      key: 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
      vname: 'UserAuthentication'
      baseline: 1

    # 6. Data Protection: Disable AutoRun/AutoPlay for all drives
    - hive: 'HKLM'
      key: 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
      vname: 'NoDriveTypeAutoRun'
      baseline: 255

    # 7. Defender: Ensure Windows Defender Anti-Spyware is NOT disabled
    - hive: 'HKLM'
      key: 'SOFTWARE\Policies\Microsoft\Windows Defender'
      vname: 'DisableAntiSpyware'
      baseline: 0

    # 8. Networking: Disable LLMNR (Prevents credential spoofing/poisoning)
    - hive: 'HKLM'
      key: 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
      vname: 'EnableMulticast'
      baseline: 0

    # 9. Information Disclosure: Restrict Anonymous access to Named Pipes/Shares
    - hive: 'HKLM'
      key: 'SYSTEM\CurrentControlSet\Control\Lsa'
      vname: 'RestrictAnonymous'
      baseline: 1

    # 10. Accessibility: Disable Sticky Keys (Common bypass for physical access)
    - hive: 'HKU'
      key: '.DEFAULT\Control Panel\Accessibility\StickyKeys'
      vname: 'Flags'
      baseline: 506

    # Global Beacon Interval (10 seconds)
    - interval: 10
    - disable_during_state_run: True
