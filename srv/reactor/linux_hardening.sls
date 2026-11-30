{#-
  Turns drift into `state.apply linux_hardening.<check>` on the minion.

  Inputs (see reactor.conf):
    .../linux_hardening_drift/hardening/drift/<check>   polling beacon
    .../linux_hardening_inotify/<watched dir>           file change fast path
    .../linux_hardening_service/<svc>                   auditd or firewalld stopped

  Event data comes from the minion and is not trusted:
    - the SLS name is chosen from a fixed allowlist, never copied from data
    - no event data is passed to the state; each state reads the target's own
      pillar, so a forged event can at most re-apply that minion's baseline
    - data['id'] is rendered with `| json` so it can't inject YAML

  queue: True runs reactions for one minion one after another instead of
  failing because a state run is already in progress.
  hardening/alert/* events are not handled here; route them to your alerting.
-#}
{%- set allowed = ['sysctl', 'sshd', 'sudoers', 'file_modes', 'apparmor', 'selinux', 'auditd', 'ufw', 'firewalld'] %}
{%- set services = {'auditd': 'auditd', 'firewalld': 'firewalld'} %}
{%- set ns = namespace(sls=[]) %}
{%- if '/hardening/drift/' in tag %}
{%-   if data.get('check') in allowed %}
{%-     set ns.sls = [data['check']] %}
{%-   endif %}
{%- elif 'inotify/' in tag %}
{%-   set path = data.get('path', '') | string %}
{%-   if path.startswith('/etc/ssh/') %}
{%-     set ns.sls = ['sshd', 'file_modes'] %}
{%-   elif path == '/etc/sudoers' or path == '/etc/sudoers.d' or path.startswith('/etc/sudoers.d/') %}
{%-     set ns.sls = ['sudoers', 'file_modes'] %}
{%-   elif path == '/etc/selinux/config' %}
{%-     set ns.sls = ['selinux'] %}
{%-   elif path in ['/etc/shadow', '/etc/gshadow'] or path.startswith('/etc/cron.') %}
{%-     set ns.sls = ['file_modes'] %}
{%-   endif %}
{%- elif 'service/' in tag %}
{%-   set svc = data.get('service_name') %}
{%-   if (svc | string) in services and (data.get(svc | string) or {}).get('running') is sameas false %}
{%-     set ns.sls = [services[svc | string]] %}
{%-   endif %}
{%- endif %}

{%- if ns.sls %}
linux_hardening_remediate:
  local.state.apply:
    - tgt: {{ data['id'] | json }}
    - arg:
      - {{ ('linux_hardening.' ~ ns.sls | join(',linux_hardening.')) | json }}
    - kwarg:
        queue: True
{%- endif %}
