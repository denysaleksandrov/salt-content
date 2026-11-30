{#-
  8. Put profiles that slipped to complain mode back into enforce.
  aa-enforce clears the complain flag and any force-complain/ link in the
  profile file. The reload then fixes profiles flipped only at runtime.
  If AppArmor is off in the kernel there is nothing to do here: the beacon
  raises an alert, because only a reboot fixes it.
-#}
{%- set profiles = salt['linux_hardening.apparmor_complain_profiles']() %}
{%- if salt['linux_hardening.remediate']('apparmor') and profiles %}
linux_hardening_apparmor_utils:
  pkg.installed:
    - name: apparmor-utils
{%- for path in salt['linux_hardening.apparmor_complain_files']() %}

linux_hardening_apparmor_enforce_{{ path }}:
  cmd.run:
    - name: aa-enforce {{ path }}
    - require:
      - pkg: linux_hardening_apparmor_utils
    - require_in:
      - cmd: linux_hardening_apparmor_reload
{%- endfor %}

linux_hardening_apparmor_reload:
  cmd.run:
    - name: systemctl reload apparmor
{%- else %}
linux_hardening_apparmor_nothing:
  test.show_notification:
    - text: No profiles in complain mode to fix, AppArmor is off in the kernel, or the check is disabled or alert-only.
{%- endif %}
