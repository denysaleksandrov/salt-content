import json
import logging

log = logging.getLogger(__name__)

_DEFAULTS = {"max_attempts": 5, "retry_every": 20}

# Per-check state kept across beacon runs in this minion process.
_streak = {}  # consecutive drifting runs
_last_alert = {}  # signature of the last alert sent, so alerts fire on change only


def __virtual__():
    """Load on Linux minions only."""
    if __grains__.get("kernel") == "Linux":
        return "linux_hardening_drift"
    return False, "This beacon only runs on Linux."


def _options(config):
    opts = dict(_DEFAULTS)
    for item in config:
        if isinstance(item, dict):
            for key in _DEFAULTS:
                if key in item:
                    opts[key] = item[key]
    return opts


def validate(config):
    """
    The checks and their baselines come from pillar ``linux_hardening``; the
    beacon config only carries options. ``max_attempts`` and ``retry_every``
    must be positive integers.
    """
    if not isinstance(config, list):
        return False, "Configuration for linux_hardening_drift must be a list."
    for key, value in _options(config).items():
        try:
            if int(value) < 1:
                raise ValueError
        except (TypeError, ValueError):
            return False, f"{key} must be a positive integer, got {value!r}."
    return True, "Valid configuration."


def beacon(config):
    """
    Poll each enabled hardening check and emit events.

    .. code-block:: yaml

        beacons:
          linux_hardening_drift:
            - interval: 30
            - disable_during_state_run: True
            - max_attempts: 5    # drift events before giving up and alerting
            - retry_every: 20    # after giving up, retry once every N runs

    ``hardening/drift/<check>`` is fired while a check drifts and remediation
    is allowed; the reactor turns it into ``state.apply linux_hardening.<check>``.

    After ``max_attempts`` consecutive drifting runs, remediation is clearly
    not sticking (Docker re-enabling ip_forward, an earlier sshd drop-in, a
    locked audit config). The beacon then fires one ``hardening/alert/<check>``
    and backs off to one retry every ``retry_every`` runs instead of fighting
    every interval.

    ``hardening/alert/<check>`` is also fired for problems remediation can't
    fix (AppArmor off at boot, locked audit rules, sshd -T failing) and for
    drift on checks listed in ``alert_only``. Alerts fire when their content
    changes, not on every run.
    """
    opts = _options(config)
    max_attempts = int(opts["max_attempts"])
    retry_every = int(opts["retry_every"])
    ret = []

    try:
        checks = __salt__["linux_hardening.enabled_checks"]()
    except KeyError:
        log.error(
            "linux_hardening_drift: execution module linux_hardening is not loaded; "
            "run saltutil.sync_all"
        )
        return ret

    for name in checks:
        try:
            res = __salt__["linux_hardening.check"](name)
            can_fix = __salt__["linux_hardening.remediate"](name)
        except Exception:  # pylint: disable=broad-except
            log.exception("linux_hardening_drift: check %s failed", name)
            continue

        mismatches = res.get("mismatches") or {}
        alerts = list(res.get("alerts") or [])

        if mismatches and can_fix:
            streak = _streak.get(name, 0) + 1
            _streak[name] = streak
            over = streak - max_attempts
            if over <= 0 or over % retry_every == 0:
                ret.append(
                    {
                        "tag": f"hardening/drift/{name}",
                        "check": name,
                        "status": "drift",
                        "mismatches": mismatches,
                        "attempt": streak,
                    }
                )
            if over > 0:
                alerts.append(
                    f"drift persists after {max_attempts} remediation attempts; something "
                    f"is changing it back. Retrying every {retry_every} runs."
                )
        elif mismatches:
            alerts.append("drift detected; this check is alert-only on this minion")
        else:
            _streak.pop(name, None)

        if alerts:
            signature = json.dumps([alerts, mismatches], sort_keys=True, default=str)
            if _last_alert.get(name) != signature:
                _last_alert[name] = signature
                ret.append(
                    {
                        "tag": f"hardening/alert/{name}",
                        "check": name,
                        "status": "alert",
                        "alerts": alerts,
                        "mismatches": mismatches,
                    }
                )
        else:
            _last_alert.pop(name, None)

    return ret
