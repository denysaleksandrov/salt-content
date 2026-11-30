{#-
  Ubuntu hardening baselines. One source of truth for the linux_hardening
  execution module, the linux_hardening_drift beacon and the
  linux_hardening.* remediation states.

  Per-role values come from the minion's `roles` grain:

    salt '<minion>' grains.append roles k8s
    salt '<minion>' saltutil.refresh_pillar
    salt '<minion>' beacons.reset

    k8s     ip_forward=1 and bridge-nf-call-iptables=1; no ufw (it conflicts
            with kube-proxy and CNI chains)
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
    - apparmor
    - auditd
{%- if 'k8s' not in roles %}
    - ufw
{%- endif %}

  # Checks listed here only raise hardening/alert events and are never fixed
  # automatically. Useful while rolling out, e.g. [sudoers, ufw].
  alert_only:
    - sshd
    - sudoers

  # 1. SSH settings in effect, verified with `sshd -T` (which reads drop-ins).
  #    sshd keeps the first value it reads, and cloud images ship
  #    50-cloud-init.conf with PasswordAuthentication yes, so the drop-in must
  #    sort first. Quote 'no': YAML reads a bare no as false.
  sshd:
    dropin: /etc/ssh/sshd_config.d/00-salt.conf
    service: ssh
    options:
      PermitRootLogin: 'no'
      PasswordAuthentication: 'no'
      KbdInteractiveAuthentication: 'no'
      MaxAuthTries: 3

  # 2. sudoers integrity. /etc/sudoers must match `main`, and /etc/sudoers.d
  #    may hold only the files in `d` (contents managed) and `keep` (allowed,
  #    contents not managed). Anything else is deleted. Every file is checked
  #    with `visudo -c -f` before it is written. sudo ignores names with '.'
  #    or '~'. 90-cloud-init-users is kept so the image's default user keeps
  #    sudo; move it into `d` with explicit contents to manage it, and only
  #    drop it once another admin path exists.
  sudoers:
    main: |
      Defaults	env_reset
      Defaults	mail_badpass
      Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
      Defaults	use_pty

      root	ALL=(ALL:ALL) ALL
      %admin	ALL=(ALL) ALL
      %sudo	ALL=(ALL:ALL) ALL

      #includedir /etc/sudoers.d
    d: {}
    keep:
      - 90-cloud-init-users

  # 3. Critical file permissions. Only owner and mode are enforced, never
  #    content. Paths that don't exist are skipped. Quote modes.
  file_modes:
    /etc/shadow: {user: root, group: shadow, mode: '0640'}
    /etc/gshadow: {user: root, group: shadow, mode: '0640'}
    /etc/sudoers: {user: root, group: root, mode: '0440'}
    /etc/ssh/sshd_config: {user: root, group: root, mode: '0600'}
    /etc/cron.d: {user: root, group: root, mode: '0700'}
    /etc/cron.hourly: {user: root, group: root, mode: '0700'}
    /etc/cron.daily: {user: root, group: root, mode: '0700'}
    /etc/cron.weekly: {user: root, group: root, mode: '0700'}
    /etc/cron.monthly: {user: root, group: root, mode: '0700'}
    /etc/cron.yearly: {user: root, group: root, mode: '0700'}

  # 4-7. sysctl. `key: value` compares for equality; `compare: ge` accepts a
  #    stricter (higher) value too. Keys this kernel doesn't have are skipped.
  #    Persisted to /etc/sysctl.d/99-zz-salt.conf, which sorts after Ubuntu's
  #    99-sysctl.conf (-> /etc/sysctl.conf). Salt's default 99-salt.conf sorts
  #    before it and is overridden at boot.
  sysctl:
    # 4. Kernel info leaks
    kernel.kptr_restrict: {{ 1 if 'perf' in roles else 2 }}
    kernel.dmesg_restrict: 1
    kernel.randomize_va_space: 2
    # 5. Process isolation. unprivileged_bpf_disabled=1 can't be changed back
    #    until reboot, so only the boot config can drift.
    kernel.yama.ptrace_scope: {baseline: 1, compare: ge}
    kernel.unprivileged_bpf_disabled: {baseline: 1, compare: ge}
    kernel.apparmor_restrict_unprivileged_userns: 1   # 24.04+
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

  # 8. AppArmor: module enabled and no profile in complain mode. If AppArmor
  #    was turned off at boot (apparmor=0), only a reboot fixes it, so that
  #    raises an alert and nothing is remediated. List profiles that are meant
  #    to stay in complain mode (fnmatch patterns, e.g. 'snap.*' for devmode
  #    snaps). Check `aa-status` on a reference host first.
  apparmor:
    complain_allowed: []

  # 9. auditd: installed, running, enabled, and at least min_rules rules
  #    loaded (default: the number of rules below). Not installed on Ubuntu by
  #    default; remediation installs it. immutable: True appends `-e 2`, which
  #    makes rules tamper-proof but means rule drift can only raise an alert
  #    until reboot. Tamper-proof or self-healing: pick one.
  auditd:
    package: auditd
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
      - '-w /etc/apparmor.d -p wa -k mac_policy'
      - '-w /usr/sbin/insmod -p x -k modules'
      - '-w /usr/sbin/rmmod -p x -k modules'
      - '-w /usr/sbin/modprobe -p x -k modules'
      - '-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules'

  # 10. Host firewall. Before ufw is enabled or its defaults change, the SSH
  #     rule and an outbound rule to the connected Salt master on 4505/4506 are
  #     added (both computed on the minion). ssh_rule must match sshd's port.
  #     Write extra rules exactly as `ufw show added` prints them, without the
  #     leading "ufw". With prune: False, rules not listed here only raise an
  #     alert; with prune: True they are deleted. Kubernetes nodes are excluded
  #     above.
  ufw:
    ssh_rule: allow 22/tcp
    defaults:
      incoming: deny
      outgoing: allow
    rules: []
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
  # The /etc watch excludes everything but the files the reactor acts on.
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
    - coalesce: True
    - disable_during_state_run: True

  # Fast path for auditd stopping.
  linux_hardening_service:
    - beacon_module: service
    - services:
        auditd:
          onchangeonly: True
    - interval: 10
    - disable_during_state_run: True
