{#-
  9. auditd installed, running, enabled, rules loaded. Rule reloads are
  skipped while the rules are locked (`enabled 2`): they would fail, and
  only a reboot loads new rules then. The beacon raises an alert instead.
-#}
{%- set a = salt['pillar.get']('linux_hardening:auditd', {}) %}
{%- set rules = salt['linux_hardening.auditd_rules']() %}
{%- set min_rules = a.get('min_rules', rules | length) | int %}
{%- set unlocked = "auditctl -s | grep -qx 'enabled [01]'" %}
{%- if salt['linux_hardening.remediate']('auditd') %}
linux_hardening_auditd_pkg:
  pkg.installed:
    - name: {{ a.get('package', 'auditd') | json }}

linux_hardening_auditd_rules:
  file.managed:
    - name: /etc/audit/rules.d/50-salt.rules
    - user: root
    - group: root
    - mode: '0640'
    - contents: {{ ("## Managed by Salt (linux_hardening.auditd)\n" ~ rules | join("\n") ~ "\n") | json }}
    - require:
      - pkg: linux_hardening_auditd_pkg

linux_hardening_auditd_immutable:
{%- if a.get('immutable') %}
  file.managed:
    - name: /etc/audit/rules.d/99-zz-salt-immutable.rules
    - user: root
    - group: root
    - mode: '0640'
    - contents: "## Managed by Salt: lock audit rules until reboot\n-e 2\n"
    - require:
      - pkg: linux_hardening_auditd_pkg
{%- else %}
  file.absent:
    - name: /etc/audit/rules.d/99-zz-salt-immutable.rules
{%- endif %}

linux_hardening_auditd_service:
  service.running:
    - name: auditd
    - enable: True
    - require:
      - file: linux_hardening_auditd_rules
      - file: linux_hardening_auditd_immutable

linux_hardening_auditd_enable:
  cmd.run:
    - name: auditctl -e 1
    - onlyif: auditctl -s | grep -qx 'enabled 0'
    - require:
      - service: linux_hardening_auditd_service

linux_hardening_auditd_load_changed:
  cmd.run:
    - name: augenrules --load
    - onlyif: {{ unlocked | json }}
    - onchanges:
      - file: linux_hardening_auditd_rules
      - file: linux_hardening_auditd_immutable
    - require:
      - cmd: linux_hardening_auditd_enable

linux_hardening_auditd_load_missing:
  cmd.run:
    - name: augenrules --load
    - onlyif: {{ unlocked | json }}
    - unless: test "$(auditctl -l | grep -c '^-')" -ge {{ min_rules }}
    - require:
      - cmd: linux_hardening_auditd_load_changed
{%- else %}
linux_hardening_auditd_skipped:
  test.show_notification:
    - text: auditd is disabled or alert-only on this minion.
{%- endif %}
