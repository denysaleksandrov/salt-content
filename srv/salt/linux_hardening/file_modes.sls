{#-
  3. Owner and mode only. Files use replace: False and create: False, so
  content is never touched and a missing file is never created.
-#}
{%- if salt['linux_hardening.remediate']('file_modes') %}
{%- for path, spec in salt['linux_hardening.file_mode_targets']().items() %}
linux_hardening_file_mode_{{ path }}:
{%-   if spec.kind == 'dir' %}
  file.directory:
    - name: {{ path | json }}
{%-   else %}
  file.managed:
    - name: {{ path | json }}
    - replace: False
    - create: False
{%-   endif %}
    - user: {{ spec.user | json }}
    - group: {{ spec.group | json }}
    - mode: {{ spec.mode | json }}
{%- else %}
linux_hardening_file_modes_none:
  test.show_notification:
    - text: None of the paths in pillar linux_hardening:file_modes exist.
{%- endfor %}
{%- else %}
linux_hardening_file_modes_skipped:
  test.show_notification:
    - text: file_modes is disabled or alert-only on this minion.
{%- endif %}
