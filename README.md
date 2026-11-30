


Rocky beacons setup and test
```bash
TGT="salt-minion-* and G@os:Rocky"

salt -C "$TGT" saltutil.sync_all
salt -C "$TGT" saltutil.refresh_pillar
salt -C "$TGT" beacons.reset
salt -C "$TGT" beacons.list
salt -C "$TGT" beacons.list return_yaml=False --out=json --static | jq 'map_values(keys)'

for c in sysctl sshd sudoers file_modes selinux auditd firewalld; do     printf '%-11s ' "$c";     salt -C "$TGT" linux_hardening.remediate $c --out=json --static |       jq -r '[.[]] | group_by(.) | map("\(.[0]) x\(length)") | join(", ")';   done


salt -C "$TGT" cmd.run 'chmod 0755 /etc/cron.d; sysctl -w kernel.kptr_restrict=0; sysctl -w kernel.dmesg_restrict=0; firewall-cmd --permanent --add-port=9101/tcp; firewall-cmd --reload; sed -i -E "s/^([[:space:]]*MaxAuthTries)[[:space:]]+.*/\1 6/" /etc/ssh/sshd_config.d/00-salt.conf; systemctl reload sshd'
```

Ubuntu beacons setup and test
```bash
salt -C "G@os:Ubuntu" saltutil.sync_all
salt -C "G@os:Ubuntu" saltutil.refresh_pillar
salt -C "G@os:Ubuntu" beacons.reset
salt -C "G@os:Ubuntu" beacons.list
salt -C "G@os:Ubuntu" beacons.list return_yaml=False --out=json --static | jq 'map_values(keys)'

salt -C "G@os:Ubuntu" linux_hardening.check ufw

salt -C "G@os:Ubuntu" cmd.run 'chmod 0755 /etc/cron.d; sysctl -w kernel.kptr_restrict=0; sysctl -w kernel.dmesg_restrict=0; ufw allow 9101/tcp; sed -i -E "s/^([[:space:]]*MaxAuthTries)[[:space:]]+.*/\1 6/" /etc/ssh/sshd_config.d/00-salt.conf; systemctl reload ssh; echo "# drift test" >> /etc/sudoers; echo "# drift test" > /etc/sudoers.d/zz-drift-test; chmod 0440 /etc/sudoers.d/zz-drift-test; auditctl -D'

salt -C "G@os:Ubuntu" linux_hardening.audit --timeout=120 --out=json --static > /tmp/audit_ub.json

jq -r '[to_entries[] | select(.value|type=="object") | .value | to_entries[] | {check:.key, status:.value.status}] | group_by(.check)[] | .[0].check + ": " + ([group_by(.status)[] | "\(.[0].status) x\(length)"] | join(", "))' /tmp/audit_ub.json
```
