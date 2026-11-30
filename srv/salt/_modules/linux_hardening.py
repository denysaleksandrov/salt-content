"""
Detection and remediation helpers for the Ubuntu and Rocky Linux hardening knobs.

Baselines live in pillar ``linux_hardening`` (``linux_hardening.sls`` for Ubuntu,
``linux_hardening_rocky.sls`` for Rocky). Each distro enables the checks that fit it:
``apparmor`` and ``ufw`` on Ubuntu, ``selinux`` and ``firewalld`` on Rocky. The ``linux_hardening_drift``
beacon calls :py:func:`check` for each enabled check and fires drift or alert
events. The ``linux_hardening.*`` states call the ``*_targets`` / ``*_plan``
helpers while rendering, so detection and remediation share one code path.

CLI:

.. code-block:: bash

    salt -C 'G@os:Ubuntu or G@os:Rocky' linux_hardening.audit
    salt '<minion>' linux_hardening.check sshd
"""
import fnmatch
import grp
import logging
import os
import pwd
import re
import shutil
import stat

log = logging.getLogger(__name__)

__virtualname__ = "linux_hardening"

# Run order. The reactor's allowlist and the state file names use the same names.
CHECKS = (
    "sysctl",
    "sshd",
    "sudoers",
    "file_modes",
    "apparmor",
    "selinux",
    "auditd",
    "ufw",
    "firewalld",
)

# Module-level so tests can point them at a temp dir.
_PROC_SYS = "/proc/sys"
_SUDOERS = "/etc/sudoers"
_SUDOERS_D = "/etc/sudoers.d"
_SSHD_PRIVSEP = "/run/sshd"
_APPARMOR_ENABLED = "/sys/module/apparmor/parameters/enabled"
_APPARMOR_PROFILES = "/sys/kernel/security/apparmor/profiles"
_APPARMOR_D = "/etc/apparmor.d"
_UFW_DEFAULTS = "/etc/default/ufw"
_SELINUX_ENFORCE = "/sys/fs/selinux/enforce"
_SELINUX_CONFIG = "/etc/selinux/config"
_SBIN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

# Values from pillar end up in shell commands and config files, so each kind
# is limited to the characters it legitimately needs.
_SYSCTL_KEY = re.compile(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+$")
_SSHD_KEY = re.compile(r"^[A-Za-z]+$")
_SSHD_VALUE = re.compile(r"^[A-Za-z0-9,._@:/+\-]+$")
_SUDOERS_NAME = re.compile(r"^[A-Za-z0-9_\-]+$")  # sudo skips names with '.' or '~'
_UFW_RULE = re.compile(r"^[A-Za-z0-9 ./:,_\-]+$")
_PROFILE_FILE = re.compile(r"^[A-Za-z0-9_.@+\-]+$")
_AA_HEADER = re.compile(
    r"^\s*(?:profile\s+(\S+)(?:\s+\S+)?|(/\S+))\s+flags\s*=\s*\(([^)]*)\)", re.M
)
_SELINUX_MODES = ("enforcing", "permissive")
_SELINUX_CONFIG_MODE = re.compile(r"^[ \t]*SELINUX[ \t]*=[ \t]*([A-Za-z]+)[ \t]*$", re.M)
_FW_NAME = re.compile(r"^[A-Za-z0-9_\-]+$")
_FW_PORT = re.compile(r"^[0-9]+(-[0-9]+)?/(tcp|udp|sctp|dccp)$")
_UFW_POLICY = {"DROP": "deny", "ACCEPT": "allow", "REJECT": "reject"}
_UFW_DEFAULT_KEYS = {
    "incoming": "DEFAULT_INPUT_POLICY",
    "outgoing": "DEFAULT_OUTPUT_POLICY",
    "routed": "DEFAULT_FORWARD_POLICY",
}

_warned = set()


def __virtual__():
    if __grains__.get("kernel") == "Linux":
        return __virtualname__
    return False, "linux_hardening only runs on Linux."


# ---------------------------------------------------------------- helpers


def _pillar(key, default=None):
    """
    Read a top-level pillar key straight from ``__pillar__``.

    ``pillar.get`` is deliberately not used: with Salt Enterprise's pillar
    module it returns ``**********`` for every value unless called with
    ``unmask=True``, which would hide every check name from this module.
    """
    value = (__pillar__ or {}).get(key, default)
    return default if value is None else value


def _cfg():
    return _pillar("linux_hardening", {})


def _warn_once(key, msg, *args):
    """The beacon calls checks every interval; log each config problem once."""
    if key not in _warned:
        _warned.add(key)
        log.warning("linux_hardening: " + msg, *args)


def _result(mismatches=None, alerts=None, skipped=""):
    mismatches = mismatches or {}
    alerts = alerts or []
    if mismatches:
        status = "drift"
    elif alerts:
        status = "alert"
    elif skipped:
        status = "skipped"
    else:
        status = "compliant"
    ret = {"status": status, "mismatches": mismatches, "alerts": alerts}
    if skipped:
        ret["skipped"] = skipped
    return ret


def _which(name):
    return shutil.which(name, path=_SBIN_PATH)


def _run(argv):
    ret = __salt__["cmd.run_all"](
        argv, python_shell=False, ignore_retcode=True, output_loglevel="quiet"
    )
    return ret.get("retcode", 1), ret.get("stdout", ""), ret.get("stderr", "")


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _body(text):
    """file.managed's contents_newline appends a final newline; match that."""
    text = str(text)
    return text if text.endswith("\n") else text + "\n"


# ---------------------------------------------------------------- public API


def enabled_checks():
    """
    Checks enabled for this minion in pillar ``linux_hardening:checks``, in run order.

    CLI Example: ``salt '<minion>' linux_hardening.enabled_checks``
    """
    wanted = _cfg().get("checks") or []
    unknown = sorted(set(map(str, wanted)) - set(CHECKS))
    if unknown:
        _warn_once(("unknown", tuple(unknown)), "ignoring unknown checks %s", unknown)
    return [c for c in CHECKS if c in wanted]


def remediate(name):
    """
    True when check ``name`` is enabled and not listed in
    ``linux_hardening:alert_only``. Inline pillar ``linux_hardening_force: true``
    overrides ``alert_only`` for a manual run.
    """
    if name not in enabled_checks():
        return False
    if _pillar("linux_hardening_force", False):
        return True
    return name not in (_cfg().get("alert_only") or [])


def check(name):
    """
    Run one check. Returns ``status`` (compliant, drift, alert, skipped),
    ``mismatches`` (what remediation would fix) and ``alerts`` (what it can't).

    CLI Example: ``salt '<minion>' linux_hardening.check ufw``
    """
    fn = _CHECKS.get(name)
    if fn is None:
        return {
            "status": "unknown",
            "mismatches": {},
            "alerts": [f"unknown check '{name}'; known checks: {', '.join(CHECKS)}"],
        }
    return fn(_cfg())


def audit():
    """
    Run every enabled check without changing anything.

    CLI Example: ``salt -C 'G@os:Ubuntu or G@os:Rocky' linux_hardening.audit``
    """
    return {name: check(name) for name in enabled_checks()}


# ---------------------------------------------------------------- 4-7 sysctl


def _sysctl_specs(cfg):
    out = {}
    for key, spec in (cfg.get("sysctl") or {}).items():
        if isinstance(spec, dict):
            baseline, compare = spec.get("baseline"), spec.get("compare", "eq")
        else:
            baseline, compare = spec, "eq"
        try:
            baseline = int(baseline)
        except (TypeError, ValueError):
            _warn_once(("sysctl-cfg", key), "sysctl %s baseline is not an integer", key)
            continue
        if not _SYSCTL_KEY.match(str(key)) or compare not in ("eq", "ge"):
            _warn_once(("sysctl-cfg", key), "ignoring sysctl %s (bad name or compare)", key)
            continue
        out[str(key)] = (baseline, compare)
    return out


def _read_sysctl(key):
    text = _read(os.path.join(_PROC_SYS, *key.split(".")))
    try:
        return int(text.strip())
    except (AttributeError, ValueError):
        _warn_once(
            ("sysctl", key),
            "cannot read %s as a single integer (absent on this kernel?); skipping it",
            key,
        )
        return None


def _check_sysctl(cfg):
    mismatches = {}
    for key, (baseline, compare) in sorted(_sysctl_specs(cfg).items()):
        current = _read_sysctl(key)
        if current is None:
            continue
        ok = current >= baseline if compare == "ge" else current == baseline
        if not ok:
            mismatches[key] = {
                "current": current,
                "expected": baseline if compare == "eq" else f">= {baseline}",
            }
    return _result(mismatches)


def sysctl_targets():
    """
    ``{key: value}`` to set and persist. A ``compare: ge`` key that is already
    stricter keeps its current value, because lowering it is both weaker and,
    for knobs like ptrace_scope=3, refused by the kernel until reboot. Keys the
    kernel doesn't have are left out.
    """
    out = {}
    for key, (baseline, compare) in sorted(_sysctl_specs(_cfg()).items()):
        current = _read_sysctl(key)
        if current is None:
            continue
        out[key] = current if (compare == "ge" and current >= baseline) else baseline
    return out


# ---------------------------------------------------------------- 1 sshd


def _sshd_value(value):
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return str(value)


def _sshd_options(cfg):
    out = []
    for key, value in ((cfg.get("sshd") or {}).get("options") or {}).items():
        value = _sshd_value(value)
        if _SSHD_KEY.match(str(key)) and _SSHD_VALUE.match(value):
            out.append([str(key), value])
        else:
            _warn_once(("sshd-cfg", key), "ignoring sshd option %r=%r", key, value)
    return out


def sshd_options():
    """Validated ``[[Option, value], ...]`` from pillar ``linux_hardening:sshd:options``."""
    return _sshd_options(_cfg())


def _check_sshd(cfg):
    options = _sshd_options(cfg)
    if not options:
        return _result(skipped="no sshd options in pillar")
    sshd = _which("sshd")
    if not sshd:
        return _result(skipped="sshd is not installed")
    # sshd -T exits early without its privilege separation directory, which
    # only exists while ssh.service runs (24.04 starts it on first connection).
    # This is what systemd's RuntimeDirectory= would create.
    try:
        os.makedirs(_SSHD_PRIVSEP, mode=0o755, exist_ok=True)
    except OSError:
        pass
    rc, out, err = _run([sshd, "-T"])
    if rc != 0:
        msg = (err or out).strip()[:500]
        return _result(alerts=[f"sshd -T failed, so sshd would not restart: {msg}"])
    effective = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if parts:
            effective.setdefault(parts[0].lower(), parts[1].strip() if len(parts) > 1 else "")
    mismatches = {}
    for key, value in options:
        current = effective.get(key.lower())
        if current is None:
            _warn_once(("sshd-T", key), "sshd -T does not report %s; not checking it", key)
            continue
        if current.lower() != value.lower():
            mismatches[key] = {"current": current, "expected": value}
    return _result(mismatches)


# ---------------------------------------------------------------- 2 sudoers


def _sudoers_files(cfg):
    out = {}
    for name, body in ((cfg.get("sudoers") or {}).get("d") or {}).items():
        if _SUDOERS_NAME.match(str(name)):
            out[str(name)] = _body(body)
        else:
            _warn_once(
                ("sudoers-name", name),
                "ignoring sudoers.d/%s: sudo skips names containing '.' or '~'",
                name,
            )
    return out


def sudoers_files():
    """Validated ``{name: contents}`` that must be the only files in /etc/sudoers.d."""
    return _sudoers_files(_cfg())


def sudoers_keep():
    """Names allowed in /etc/sudoers.d whose contents are not managed."""
    keep = (_cfg().get("sudoers") or {}).get("keep") or []
    return [str(n) for n in keep if _SUDOERS_NAME.match(str(n))]


def _content_problem(path, want):
    have = _read(path)
    if have is None:
        return "unreadable" if os.path.lexists(path) else "missing"
    return None if have == want else "content differs"


def _check_sudoers(cfg):
    scfg = cfg.get("sudoers") or {}
    mismatches = {}
    if scfg.get("main") is not None:
        problem = _content_problem(_SUDOERS, _body(scfg["main"]))
        if problem:
            mismatches[_SUDOERS] = problem
    if "d" in scfg:
        expected = _sudoers_files(cfg)
        keep = {str(n) for n in (scfg.get("keep") or [])}
        try:
            present = set(os.listdir(_SUDOERS_D))
        except OSError:
            present = set()
        for name in sorted(present - set(expected) - keep):
            mismatches[f"{_SUDOERS_D}/{name}"] = "unexpected file"
        for name, body in sorted(expected.items()):
            problem = _content_problem(os.path.join(_SUDOERS_D, name), body)
            if problem:
                mismatches[f"{_SUDOERS_D}/{name}"] = problem
    return _result(mismatches)


# ---------------------------------------------------------------- 3 file modes


def _norm_mode(mode):
    """Same reading as Salt's file states: '0640', '640' and 640 all mean 0640."""
    return (str(mode).strip().lstrip("0") or "0").zfill(4)


def _file_mode_specs(cfg):
    out = {}
    for path, spec in (cfg.get("file_modes") or {}).items():
        spec = spec or {}
        if not str(path).startswith("/"):
            _warn_once(("mode-cfg", path), "ignoring file_modes entry %r (not absolute)", path)
            continue
        out[str(path)] = {
            "user": str(spec.get("user", "root")),
            "group": str(spec.get("group", "root")),
            "mode": _norm_mode(spec.get("mode", "0644")),
        }
    return out


def _owner(st):
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return user, group


def file_mode_targets():
    """
    Pillar ``linux_hardening:file_modes`` entries that exist, each with ``kind``
    set to ``file`` or ``dir``. Missing paths are left out, so remediation never
    creates them.
    """
    out = {}
    for path, spec in sorted(_file_mode_specs(_cfg()).items()):
        if os.path.isdir(path):
            out[path] = dict(spec, kind="dir")
        elif os.path.isfile(path):
            out[path] = dict(spec, kind="file")
    return out


def _check_file_modes(cfg):
    mismatches = {}
    for path, want in sorted(_file_mode_specs(cfg).items()):
        try:
            st = os.stat(path)
        except OSError:
            continue
        user, group = _owner(st)
        have = {"user": user, "group": group, "mode": format(stat.S_IMODE(st.st_mode), "04o")}
        diff = {
            k: {"current": have[k], "expected": want[k]}
            for k in ("user", "group", "mode")
            if have[k] != want[k]
        }
        if diff:
            mismatches[path] = diff
    return _result(mismatches)


# ---------------------------------------------------------------- 8 AppArmor


def _aa_allowed(cfg, *names):
    patterns = [str(p) for p in ((cfg.get("apparmor") or {}).get("complain_allowed") or [])]
    return any(fnmatch.fnmatchcase(n, p) for n in names for p in patterns)


def _aa_complain(cfg):
    text = _read(_APPARMOR_PROFILES)
    if text is None:
        return None
    out = []
    for line in text.splitlines():
        name, sep, mode = line.strip().rpartition(" (")
        if sep and mode.rstrip(")") == "complain" and not _aa_allowed(cfg, name):
            out.append(name)
    return sorted(out)


def apparmor_complain_profiles():
    """
    Loaded profiles in complain mode, minus ``apparmor:complain_allowed``
    patterns. ``None`` when the kernel's profile list can't be read.
    """
    return _aa_complain(_cfg())


def apparmor_complain_files():
    """
    Profile files that ``aa-enforce`` should switch: files in /etc/apparmor.d
    whose header sets a complain flag, and files linked from force-complain/.
    Profiles matching ``complain_allowed`` are left alone.
    """
    cfg = _cfg()
    out = []
    try:
        names = sorted(os.listdir(_APPARMOR_D))
    except OSError:
        return out
    for fname in names:
        path = os.path.join(_APPARMOR_D, fname)
        if not _PROFILE_FILE.match(fname) or ".dpkg-" in fname or not os.path.isfile(path):
            continue
        for m in _AA_HEADER.finditer(_read(path) or ""):
            flags = [f.strip() for f in m.group(3).split(",")]
            if "complain" in flags and not _aa_allowed(cfg, m.group(1) or m.group(2), fname):
                out.append(path)
                break
    try:
        forced = sorted(os.listdir(os.path.join(_APPARMOR_D, "force-complain")))
    except OSError:
        forced = []
    for fname in forced:
        path = os.path.join(_APPARMOR_D, fname)
        if (
            _PROFILE_FILE.match(fname)
            and os.path.isfile(path)
            and path not in out
            and not _aa_allowed(cfg, fname)
        ):
            out.append(path)
    return out


def _check_apparmor(cfg):
    enabled = _read(_APPARMOR_ENABLED)
    if enabled is None or enabled.strip() != "Y":
        return _result(
            alerts=[
                "AppArmor is disabled in the kernel (apparmor=0 on the kernel "
                "command line, or not built in). Only a reboot fixes this."
            ]
        )
    complain = _aa_complain(cfg)
    if complain is None:
        return _result(alerts=[f"cannot read {_APPARMOR_PROFILES}; is securityfs mounted?"])
    return _result({name: "complain" for name in complain})


# ---------------------------------------------------------------- 8b SELinux


def _selinux_expected(cfg):
    """Return the mode from ``selinux:mode`` (default enforcing), or None when it is invalid."""
    mode = str((cfg.get("selinux") or {}).get("mode", "enforcing")).strip().lower()
    if mode not in _SELINUX_MODES:
        _warn_once(("selinux-cfg", mode), "selinux:mode %r must be one of %s", mode, _SELINUX_MODES)
        return None
    return mode


def _selinux_plan(cfg):
    """Compare the live SELinux mode and /etc/selinux/config with the pillar mode."""
    mode = _selinux_expected(cfg)
    flag = _read(_SELINUX_ENFORCE)
    runtime = {"1": "enforcing", "0": "permissive"}.get((flag or "").strip())
    found = _SELINUX_CONFIG_MODE.findall(_read(_SELINUX_CONFIG) or "")
    config = found[0].lower() if found else None
    # Without the selinuxfs flag SELinux is off in the kernel. Writing the config
    # then would force a relabel on the next boot, so nothing is planned.
    live = mode is not None and runtime is not None
    return {
        "mode": mode,
        "runtime": runtime,
        "config": config,
        "enabled": runtime is not None,
        "set_runtime": live and runtime != mode,
        "set_config": live and config != mode,
    }


def selinux_plan():
    """
    What the selinux state will do.

    Returns the wanted ``mode``, the ``runtime`` mode and the mode in
    /etc/selinux/config, whether SELinux is ``enabled`` in the kernel, and the
    ``set_runtime`` / ``set_config`` flags for the two fixes. Both flags stay
    False when SELinux is disabled, because only a relabel and reboot fix that.
    """
    return _selinux_plan(_cfg())


def _check_selinux(cfg):
    """Check that SELinux runs in, and boots into, the pillar mode."""
    plan = _selinux_plan(cfg)
    if plan["mode"] is None:
        return _result(skipped="selinux:mode must be enforcing or permissive")
    if not plan["enabled"]:
        return _result(
            alerts=[
                "SELinux is disabled (selinux=0 on the kernel command line, or "
                f"SELINUX=disabled in {_SELINUX_CONFIG}). Enabling it needs a filesystem "
                "relabel and a reboot, so Salt does not do it."
            ]
        )
    mismatches = {}
    if plan["set_runtime"]:
        mismatches["runtime"] = {"current": plan["runtime"], "expected": plan["mode"]}
    if plan["set_config"]:
        mismatches[_SELINUX_CONFIG] = {"current": plan["config"], "expected": plan["mode"]}
    return _result(mismatches)


# ---------------------------------------------------------------- 9 auditd


def _auditd_rules(cfg):
    return [" ".join(str(r).split()) for r in ((cfg.get("auditd") or {}).get("rules") or [])]


def _auditd_min_rules(cfg):
    a = cfg.get("auditd") or {}
    return int(a.get("min_rules", len(_auditd_rules(cfg))))


def auditd_rules():
    """Rule lines for /etc/audit/rules.d/50-salt.rules."""
    return _auditd_rules(_cfg())


def auditd_status():
    """``installed``, ``enabled`` (0/1/2), ``pid`` and loaded ``rules`` count from auditctl."""
    auditctl = _which("auditctl")
    if not auditctl:
        return {"installed": False}
    rc, out, err = _run([auditctl, "-s"])
    status = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            status[parts[0]] = parts[1]
    _, rules_out, _ = _run([auditctl, "-l"])
    return {
        "installed": True,
        "ok": rc == 0,
        "error": (err or out).strip()[:300] if rc else "",
        "enabled": status.get("enabled"),
        "pid": status.get("pid"),
        "rules": sum(1 for line in rules_out.splitlines() if line.startswith("-")),
    }


def _check_auditd(cfg):
    min_rules = _auditd_min_rules(cfg)
    st = auditd_status()
    if not st["installed"]:
        return _result({"auditd": "not installed"})
    if not st["ok"]:
        return _result({"auditctl -s": st["error"] or "failed"})
    mismatches, alerts = {}, []
    if st["pid"] in (None, "0"):
        mismatches["daemon"] = "not running"
    if st["enabled"] == "0":
        mismatches["enabled"] = {"current": 0, "expected": "1 or 2"}
    if st["rules"] < min_rules:
        if st["enabled"] == "2":
            alerts.append(
                f"only {st['rules']} audit rules loaded (want >= {min_rules}) and the "
                "rules are locked with -e 2; they can only be reloaded after a reboot"
            )
        else:
            mismatches["rules"] = {"current": st["rules"], "expected": f">= {min_rules}"}
    return _result(mismatches, alerts)


# ---------------------------------------------------------------- 10 ufw


def _ufw_rule(rule):
    rule = " ".join(str(rule).split())
    if rule.startswith("ufw "):
        rule = rule[4:]
    return rule if _UFW_RULE.match(rule) else None


def _ufw_required(u):
    """SSH in, and Salt out to the connected master. Added before anything else."""
    rules = []
    ssh = _ufw_rule(u.get("ssh_rule", "allow 22/tcp"))
    if ssh:
        rules.append(ssh)
    master = __opts__.get("master_ip")
    if master:
        pub = __opts__.get("publish_port", 4505)
        ret = __opts__.get("master_port", 4506)
        salt_rule = _ufw_rule(f"allow out to {master} port {pub},{ret} proto tcp")
        if salt_rule:
            rules.append(salt_rule)
    return rules


def _ufw_defaults():
    vals = {}
    for line in (_read(_UFW_DEFAULTS) or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            vals[key.strip()] = value.strip().strip("\"'").upper()
    return {
        direction: _UFW_POLICY.get(vals[key], vals[key].lower())
        for direction, key in _UFW_DEFAULT_KEYS.items()
        if vals.get(key)
    }


def _ufw_plan(cfg):
    u = cfg.get("ufw") or {}
    ufw = _which("ufw")
    required = _ufw_required(u)
    expected = list(required)
    for raw in u.get("rules") or []:
        rule = _ufw_rule(raw)
        if rule is None:
            _warn_once(("ufw-cfg", str(raw)), "ignoring ufw rule %r (unexpected characters)", raw)
        elif rule not in expected:
            expected.append(rule)
    plan = {
        "installed": bool(ufw),
        "required": required,
        "expected": expected,
        "missing": list(expected),
        "unmanaged": [],
        "defaults": {},
        "current_defaults": {},
        "active": False,
        "prune": bool(u.get("prune", False)),
    }
    if not ufw:
        return plan
    _, out, _ = _run([ufw, "show", "added"])
    added = [" ".join(line.split())[4:] for line in out.splitlines() if line.strip().startswith("ufw ")]
    plan["missing"] = [r for r in expected if r not in added]
    plan["unmanaged"] = [r for r in added if r not in expected]
    current = _ufw_defaults()
    plan["current_defaults"] = current
    for direction, policy in (u.get("defaults") or {}).items():
        policy = str(policy)
        if direction in _UFW_DEFAULT_KEYS and policy in ("allow", "deny", "reject"):
            if current.get(direction) != policy:
                plan["defaults"][direction] = policy
    rc, out, _ = _run([ufw, "status"])
    plan["active"] = rc == 0 and "Status: active" in out
    return plan


def ufw_plan():
    """
    What the ufw state will do: ``required`` (SSH and Salt) rules, ``missing``
    rules to add, ``unmanaged`` rules (deleted only with ``prune: true``),
    ``defaults`` to change, and whether ufw is ``active``.
    """
    return _ufw_plan(_cfg())


def _check_ufw(cfg):
    plan = _ufw_plan(cfg)
    if not plan["installed"]:
        return _result({"ufw": "not installed"})
    mismatches, alerts = {}, []
    if plan["missing"]:
        mismatches["missing_rules"] = plan["missing"]
    if plan["defaults"]:
        mismatches["defaults"] = {
            d: {"current": plan["current_defaults"].get(d), "expected": p}
            for d, p in plan["defaults"].items()
        }
    if not plan["active"]:
        mismatches["status"] = {"current": "inactive", "expected": "active"}
    if plan["unmanaged"]:
        if plan["prune"]:
            mismatches["unmanaged_rules"] = plan["unmanaged"]
        else:
            alerts.append(
                "ufw has rules that are not in pillar (set ufw:prune to delete them): "
                + "; ".join(plan["unmanaged"])
            )
    return _result(mismatches, alerts)


# ---------------------------------------------------------------- 10b firewalld


def _fw_names(values, pattern, what):
    """Return the unique entries of ``values`` that match ``pattern``, warning about the rest."""
    out = []
    for raw in values or []:
        item = str(raw).strip()
        if not pattern.match(item):
            _warn_once(("fw-cfg", what, item), "ignoring firewalld %s %r (unexpected characters)", what, item)
        elif item not in out:
            out.append(item)
    return out


def _fw_list(fw, zone, kind, permanent):
    """List a zone's services or ports from firewalld, or None when the query fails."""
    argv = [fw] + (["--permanent"] if permanent else []) + [f"--zone={zone}", f"--list-{kind}"]
    rc, out, _ = _run(argv)
    return sorted(out.split()) if rc == 0 else None


def _firewalld_plan(cfg):
    """Compare the zone's services, ports and default zone with the pillar baseline."""
    f = cfg.get("firewalld") or {}
    zone = str(f.get("zone", "public")).strip()
    if not _FW_NAME.match(zone):
        _warn_once(("fw-zone", zone), "ignoring firewalld zone %r (unexpected characters)", zone)
        zone = "public"
    ssh = f.get("ssh_service", "ssh")
    services = _fw_names(([ssh] if ssh else []) + list(f.get("services") or []), _FW_NAME, "service")
    ports = _fw_names(f.get("ports"), _FW_PORT, "port")
    fw = _which("firewall-cmd")
    plan = {
        "installed": bool(fw),
        "running": False,
        "error": "",
        "zone": zone,
        "current_zone": None,
        "services": services,
        "ports": ports,
        "missing_services": list(services),
        "missing_ports": list(ports),
        "unmanaged_services": [],
        "unmanaged_ports": [],
        "runtime_drift": False,
        "prune": bool(f.get("prune", False)),
    }
    if not fw:
        return plan
    rc, out, _ = _run([fw, "--state"])
    plan["running"] = rc == 0 and out.strip() == "running"
    if not plan["running"]:
        return plan
    rc, out, err = _run([fw, "--get-default-zone"])
    plan["current_zone"] = out.strip() if rc == 0 else None
    lists = {
        (kind, permanent): _fw_list(fw, zone, kind, permanent)
        for kind in ("services", "ports")
        for permanent in (True, False)
    }
    if rc != 0 or None in lists.values():
        plan["error"] = f"firewall-cmd could not read zone {zone!r}: {(err or 'is the zone defined?').strip()[:200]}"
        return plan
    for kind, wanted in (("services", services), ("ports", ports)):
        permanent = lists[(kind, True)]
        plan[f"missing_{kind}"] = [x for x in wanted if x not in permanent]
        plan[f"unmanaged_{kind}"] = [x for x in permanent if x not in wanted]
        if permanent != lists[(kind, False)]:
            plan["runtime_drift"] = True
    return plan


def firewalld_plan():
    """
    What the firewalld state will do.

    Returns the wanted ``zone``, the ``services`` and ``ports`` that must be open
    in it, those still ``missing_*`` from the permanent config, the
    ``unmanaged_*`` ones (removed only with ``prune: true``), and whether the
    runtime config differs from the permanent one (``runtime_drift``). When
    firewalld is not installed or not running, everything wanted counts as missing.
    """
    return _firewalld_plan(_cfg())


def _check_firewalld(cfg):
    """Check firewalld is running with the pillar zone, services and ports, and no runtime-only rules."""
    plan = _firewalld_plan(cfg)
    if not plan["installed"]:
        return _result({"firewalld": "not installed"})
    if not plan["running"]:
        return _result({"firewalld": "not running"})
    if plan["error"]:
        return _result(alerts=[plan["error"]])
    mismatches, alerts = {}, []
    if plan["current_zone"] != plan["zone"]:
        mismatches["default_zone"] = {"current": plan["current_zone"], "expected": plan["zone"]}
    for kind in ("services", "ports"):
        if plan[f"missing_{kind}"]:
            mismatches[f"missing_{kind}"] = plan[f"missing_{kind}"]
    if plan["runtime_drift"]:
        mismatches["runtime"] = "runtime rules differ from the permanent config"
    unmanaged = plan["unmanaged_services"] + plan["unmanaged_ports"]
    if unmanaged:
        if plan["prune"]:
            mismatches["unmanaged"] = unmanaged
        else:
            alerts.append(
                "firewalld zone has services or ports that are not in pillar (set "
                "firewalld:prune to remove them): " + "; ".join(unmanaged)
            )
    return _result(mismatches, alerts)


_CHECKS = {
    "sysctl": _check_sysctl,
    "sshd": _check_sshd,
    "sudoers": _check_sudoers,
    "file_modes": _check_file_modes,
    "apparmor": _check_apparmor,
    "selinux": _check_selinux,
    "auditd": _check_auditd,
    "ufw": _check_ufw,
    "firewalld": _check_firewalld,
}
