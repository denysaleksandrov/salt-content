{#-
  4-7. Set each sysctl now and persist it to 99-zz-salt.conf, which sorts
  after Ubuntu's 99-sysctl.conf (-> /etc/sysctl.conf) and so wins at boot.
  Salt's default 99-salt.conf sorts before it and gets overridden.
-#}
{%- if salt['linux_hardening.remediate']('sysctl') %}
{%- for key, value in salt['linux_hardening.sysctl_targets']().items() %}
linux_hardening_sysctl_{{ key }}:
  sysctl.present:
    - name: {{ key }}
    - value: {{ value }}
    - config: /etc/sysctl.d/99-zz-salt.conf
{%- else %}
linux_hardening_sysctl_none:
  test.show_notification:
    - text: No sysctl in pillar exists on this kernel.
{%- endfor %}
{%- else %}
linux_hardening_sysctl_skipped:
  test.show_notification:
    - text: sysctl is disabled or alert-only on this minion.
{%- endif %}
