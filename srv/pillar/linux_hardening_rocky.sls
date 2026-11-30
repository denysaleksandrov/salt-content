{#-
  Rocky Linux 9 hardening baselines. Same contract as linux_hardening.sls
  (Ubuntu): one `linux_hardening:` tree read by the linux_hardening execution
  module, the linux_hardening_drift beacon and the linux_hardening.* states.
  Differences from Ubuntu:

    sshd      the service is `sshd`, not `ssh`
    sudoers   admins are in group `wheel`, not `admin` / `sudo`
    files     /etc/shadow and /etc/gshadow are root:root 0000 (no `shadow` group)
    auditd    the package is `audit`; the rules watch /etc/selinux, not AppArmor
    MAC       `selinux` replaces `apparmor`
    firewall  `firewalld` replaces `ufw`
    sysctl    no `kernel.apparmor_restrict_unprivileged_userns`

  Per-role values come from the minion's `roles` grain, as on Ubuntu:

    salt '<minion>' grains.append roles k8s
    salt '<minion>' saltutil.refresh_pillar
    salt '<minion>' beacons.reset

    k8s     ip_forward=1 and bridge-nf-call-iptables=1; no firewalld (it
            conflicts with kube-proxy and CNI chains)
    cilium  rp_filter=0 (Cilium's datapath needs it)
    docker  ip_forward not checked (Docker turns it on whenever it starts)
    perf    kptr_restrict=1 so perf can resolve kernel symbols
-#}
{%- set roles = grains.get('roles', []) %}
{%- if roles is string %}{%- set roles = [roles] %}{%- endif %}
{%- set rp_filter = 0 if 'cilium' in roles else 1 %}

linux_hardening:
  # Checks the beacon polls and the reactor may remediate on this minion.
  checks:
    - sysctl
    - sshd
    - sudoers
    - file_modes
    - selinux
    - auditd
{%- if 'k8s' not in roles %}
    - firewalld
{%- endif %}

  # Checks listed here only raise hardening/alert events and are never fixed
  # automatically. Useful while rolling out, e.g. [sudoers, firewalld, selinux].
  alert_only:
    - sshd
    - sudoers

  # 1. SSH settings in effect, verified with `sshd -T`. Rocky 9's sshd_config
  #    starts with `Include /etc/ssh/sshd_config.d/*.conf` and sshd keeps the
  #    first value it reads, so the 00- drop-in beats 50-redhat.conf and the
  #    options in the main file. Quote 'no': YAML reads a bare no as false.
  sshd:
    dropin: /etc/ssh/sshd_config.d/00-salt.conf
    service: sshd
    options:
      PermitRootLogin: 'no'
      PasswordAuthentication: 'no'
      KbdInteractiveAuthentication: 'no'
      MaxAuthTries: 3

  # 2. sudoers integrity. /etc/sudoers must match `main`, and /etc/sudoers.d
  #    may hold only the files in `d` (contents managed) and `keep` (allowed,
  #    contents not managed). Anything else is deleted. Every file is checked
  #    with `visudo -c -f` before it is written. `main` is Rocky 9's stock file
  #    plus `use_pty`; diff it against /etc/sudoers on a reference host before
  #    rolling out. 90-cloud-init-users is kept so a cloud image's default user
  #    keeps sudo; drop it only once another admin path exists.
  sudoers:
    main: |
      Defaults !visiblepw
      Defaults always_set_home
      Defaults match_group_by_gid
      Defaults always_query_group_plugin
      Defaults env_reset
      Defaults env_keep = "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"
      Defaults env_keep += "MAIL PS1 PS2 QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"
      Defaults env_keep += "LC_COLLATE LC_IDENTIFICATION LC_MEASUREMENT LC_MESSAGES"
      Defaults env_keep += "LC_MONETARY LC_NAME LC_NUMERIC LC_PAPER LC_TELEPHONE"
      Defaults env_keep += "LC_TIME LC_ALL LANGUAGE LINGUAS _XKB_CHARSET XAUTHORITY"
      Defaults secure_path = /sbin:/bin:/usr/sbin:/usr/bin
      Defaults use_pty

      root ALL=(ALL) ALL
      %wheel ALL=(ALL) ALL

      #includedir /etc/sudoers.d
    d: {}
    keep:
      - 90-cloud-init-users

  # 3. Critical file permissions. Only owner and mode are enforced, never
  #    content. Paths that don't exist are skipped (Rocky 9 has no
  #    /etc/cron.yearly). Quote modes. Rocky ships shadow and gshadow as
  #    root:root 0000 and keeps them that way.
  file_modes:
    /etc/shadow: {user: root, group: root, mode: '0000'}
    /etc/gshadow: {user: root, group: root, mode: '0000'}
    /etc/sudoers: {user: root, group: root, mode: '0440'}
    /etc/ssh/sshd_config: {user: root, group: root, mode: '0600'}
    /etc/cron.d: {user: root, group: root, mode: '0700'}
    /etc/cron.hourly: {user: root, group: root, mode: '0700'}
    /etc/cron.daily: {user: root, group: root, mode: '0700'}
    /etc/cron.weekly: {user: root, group: root, mode: '0700'}
    /etc/cron.monthly: {user: root, group: root, mode: '0700'}

  # 4-7. sysctl. `key: value` compares for equality; `compare: ge` accepts a
  #    stricter (higher) value too. Keys this kernel doesn't have are skipped.
  #    Persisted to /etc/sysctl.d/99-zz-salt.conf; /etc/sysctl.conf is read
  #    last on RHEL, but it ships empty, so only a local edit there would win.
  sysctl:
    # 4. Kernel info leaks
    kernel.kptr_restrict: {{ 1 if 'perf' in roles else 2 }}
    kernel.dmesg_restrict: 1
    kernel.randomize_va_space: 2
    # 5. Process isolation. unprivileged_bpf_disabled=1 can't be changed back
    #    until reboot, so only the boot config can drift.
    kernel.yama.ptrace_scope: {baseline: 1, compare: ge}
    kernel.unprivileged_bpf_disabled: {baseline: 1, compare: ge}
    # 6. Filesystem protections
    fs.protected_symlinks: 1
    fs.protected_hardlinks: 1
    fs.protected_regular: 2
    fs.protected_fifos: {baseline: 1, compare: ge}
    fs.suid_dumpable: 0
    # 7. Network, on both `all` and `default`
    net.ipv4.conf.all.accept_redirects: 0
    net.ipv4.conf.default.accept_redirects: 0
    net.ipv6.conf.all.accept_redirects: 0
    net.ipv6.conf.default.accept_redirects: 0
    net.ipv4.conf.all.send_redirects: 0
    net.ipv4.conf.default.send_redirects: 0
    net.ipv4.conf.all.accept_source_route: 0
    net.ipv4.conf.default.accept_source_route: 0
    net.ipv6.conf.all.accept_source_route: 0
    net.ipv6.conf.default.accept_source_route: 0
    net.ipv4.tcp_syncookies: 1
    net.ipv4.conf.all.rp_filter: {{ rp_filter }}
    net.ipv4.conf.default.rp_filter: {{ rp_filter }}
{%- if 'k8s' in roles %}
    net.ipv4.ip_forward: 1
    net.bridge.bridge-nf-call-iptables: 1
{%- elif 'docker' not in roles %}
    net.ipv4.ip_forward: 0
{%- endif %}

  # 8. SELinux: running in `mode` now and set to it in /etc/selinux/config.
  #    `enforcing` or `permissive` (use permissive only while cleaning up
  #    denials, together with alert_only). If SELinux is disabled in the
  #    kernel, only a relabel and reboot enable it, so that raises an alert
  #    and nothing is remediated.
  selinux:
    mode: enforcing

  # 9. auditd: installed, running, enabled, and at least min_rules rules
  #    loaded (default: the number of rules below). Rocky's package is `audit`.
  #    immutable: True appends `-e 2`, which makes rules tamper-proof but means
  #    rule drift can only raise an alert until reboot. Tamper-proof or
  #    self-healing: pick one.
  auditd:
    package: audit
    immutable: False
    rules:
      - '-w /etc/passwd -p wa -k identity'
      - '-w /etc/group -p wa -k identity'
      - '-w /etc/shadow -p wa -k identity'
      - '-w /etc/gshadow -p wa -k identity'
      - '-w /etc/sudoers -p wa -k scope'
      - '-w /etc/sudoers.d -p wa -k scope'
      - '-w /etc/ssh/sshd_config -p wa -k sshd'
      - '-w /etc/ssh/sshd_config.d -p wa -k sshd'
      - '-w /etc/selinux -p wa -k mac_policy'
      - '-w /usr/sbin/insmod -p x -k modules'
      - '-w /usr/sbin/rmmod -p x -k modules'
      - '-w /usr/sbin/modprobe -p x -k modules'
      - '-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules'

  # 10. Host firewall. In `zone` (also the default zone) these services and
  #     ports must be in the permanent config and live. The SSH service is
  #     always added first, so the zone that becomes the default allows SSH;
  #     if sshd listens elsewhere, set ssh_service to '' and list the port.
  #     Ports are written as `8443/tcp` or `5000-5010/udp`. firewalld allows
  #     all outbound traffic, so no rule for the Salt master is needed.
  #     Stock Rocky also opens `dhcpv6-client` (listed here) and, on some
  #     installs, `cockpit`; services or ports not listed only raise an alert,
  #     or are removed with prune: True. If the runtime config differs from
  #     the permanent one (`firewall-cmd --add-port` without --permanent),
  #     the state reloads firewalld and drops the runtime-only rules.
  #     Kubernetes nodes are excluded above.
  firewalld:
    zone: public
    ssh_service: ssh
    services:
      - dhcpv6-client
    ports: []
    prune: False

beacons:
  # Polls every enabled check.
  linux_hardening_drift:
    - interval: 30
    - disable_during_state_run: True
    - max_attempts: 5
    - retry_every: 20

  # Fast path for file changes. Parent directories are watched because passwd
  # and sed -i replace files (rename), which drops a watch on the file itself.
  # The /etc watch excludes everything but the files the reactor acts on, and
  # the /etc/selinux watch everything but `config` (the policy store below it
  # is large and is not watched).
  linux_hardening_inotify:
    - beacon_module: inotify
    - files:
        /etc:
          mask: [attrib, create, moved_to, close_write, delete]
          exclude:
            - '^/etc/(?!(shadow|gshadow|sudoers|cron\.[a-z]+)$)':
                regex: True
        /etc/ssh:
          mask: [attrib, create, moved_to, moved_from, close_write, delete]
          recurse: True
          auto_add: True
        /etc/sudoers.d:
          mask: [attrib, create, moved_to, moved_from, close_write, delete]
        /etc/selinux:
          mask: [attrib, create, moved_to, close_write, delete]
          exclude:
            - '^/etc/selinux/(?!config$)':
                regex: True
    - coalesce: True
    - disable_during_state_run: True

  # Fast path for auditd or firewalld stopping.
  linux_hardening_service:
    - beacon_module: service
    - services:
        auditd:
          onchangeonly: True
{%- if 'k8s' not in roles %}
        firewalld:
          onchangeonly: True
{%- endif %}
    - interval: 10
    - disable_during_state_run: True
