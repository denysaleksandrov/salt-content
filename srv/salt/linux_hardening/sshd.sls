{#-
  1. SSH settings in effect. Guarded:
     - the drop-in is checked on its own with `sshd -t -f` before it is written
     - the full config is checked with `sshd -t` before any reload
     - try-reload-or-restart does nothing when ssh.service isn't running
       (socket activation on 24.04); the next connection reads the new config
     - finally `sshd -T` must show every option, otherwise an earlier file is
       winning and the state fails with a pointer to it
-#}
{%- set cfg = salt['pillar.get']('linux_hardening:sshd', {}) %}
{%- set options = salt['linux_hardening.sshd_options']() %}
{%- if salt['linux_hardening.remediate']('sshd') and options %}
{%- set lines = options | map('join', ' ') | list %}
{%- set expect = lines | map('lower') | join("' '") %}
linux_hardening_sshd_privsep_dir:
  file.directory:
    - name: /run/sshd
    - mode: '0755'

linux_hardening_sshd_dropin:
  file.managed:
    - name: {{ cfg.get('dropin', '/etc/ssh/sshd_config.d/00-salt.conf') | json }}
    - user: root
    - group: root
    - mode: '0600'
    - contents: {{ ("# Managed by Salt (linux_hardening.sshd). sshd keeps the first value it\n# reads, so this file must sort first in sshd_config.d.\n" ~ lines | join("\n") ~ "\n") | json }}
    - check_cmd: /usr/sbin/sshd -t -f
    - require:
      - file: linux_hardening_sshd_privsep_dir

linux_hardening_sshd_test:
  cmd.run:
    - name: /usr/sbin/sshd -t
    - onchanges:
      - file: linux_hardening_sshd_dropin

linux_hardening_sshd_reload:
  cmd.run:
    - name: systemctl try-reload-or-restart {{ cfg.get('service', 'ssh') | json }}
    - onchanges:
      - file: linux_hardening_sshd_dropin
    - require:
      - cmd: linux_hardening_sshd_test

linux_hardening_sshd_effective:
  cmd.run:
    - name: >-
        echo 'sshd -T still differs from pillar: an earlier file in
        /etc/ssh/sshd_config.d, or a line above the Include in sshd_config,
        sets these options first' >&2; exit 1
    - unless: >-
        out=$(/usr/sbin/sshd -T) &&
        for want in '{{ expect }}'; do
        printf '%s\n' "$out" | grep -qixF "$want" || exit 1; done
    - require:
      - cmd: linux_hardening_sshd_reload
{%- else %}
linux_hardening_sshd_skipped:
  test.show_notification:
    - text: sshd is disabled or alert-only on this minion, or has no options in pillar.
{%- endif %}
