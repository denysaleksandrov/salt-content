{#-
  2. sudoers integrity. Guarded: every file goes through `visudo -c -f`
  before it is written, so a bad pillar entry fails the state instead of
  breaking sudo for everyone. /etc/sudoers.d is cleaned only after every
  managed file was written, and only when pillar defines `d`.
-#}
{%- set s = salt['pillar.get']('linux_hardening:sudoers', {}) %}
{%- set ns = namespace(any=false) %}
{%- if salt['linux_hardening.remediate']('sudoers') %}
{%- if s.get('main') is not none %}
{%- set ns.any = true %}
linux_hardening_sudoers_main:
  file.managed:
    - name: /etc/sudoers
    - user: root
    - group: root
    - mode: '0440'
    - contents: {{ s.main | json }}
    - check_cmd: /usr/sbin/visudo -c -f
{%- endif %}
{%- if 'd' in s %}
{%- set ns.any = true %}
{%- set keep = salt['linux_hardening.sudoers_keep']() %}
{%- for name, body in salt['linux_hardening.sudoers_files']().items() %}
linux_hardening_sudoers_d_{{ name }}:
  file.managed:
    - name: /etc/sudoers.d/{{ name }}
    - user: root
    - group: root
    - mode: '0440'
    - contents: {{ body | json }}
    - check_cmd: /usr/sbin/visudo -c -f
    - require_in:
      - file: linux_hardening_sudoers_d_clean
{%- endfor %}

linux_hardening_sudoers_d_clean:
  file.directory:
    - name: /etc/sudoers.d
    - user: root
    - group: root
    - mode: '0750'
    - clean: True
{%- if keep %}
    - exclude_pat: {{ ('E@^(' ~ keep | join('|') ~ ')$') | json }}
{%- endif %}
{%- endif %}
{%- endif %}
{%- if not ns.any %}
linux_hardening_sudoers_skipped:
  test.show_notification:
    - text: sudoers is disabled or alert-only on this minion, or pillar sets neither main nor d.
{%- endif %}
