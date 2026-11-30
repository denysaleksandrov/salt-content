base:
  'os:Windows':
    - match: grain
    - win_beacons
  # The Linux baselines are per distro (service names, shadow group, MAC
  # system, firewall). Other distros need their own pillar.
  'os:Ubuntu':
    - match: grain
    - linux_hardening
  'os:Rocky':
    - match: grain
    - linux_hardening_rocky
