import logging

log = logging.getLogger(__name__)


def __virtual__():
    """
    Restrict this beacon to Windows minions only.

    Returns the virtual name ``win_gpo_drift`` when running on Windows,
    otherwise returns ``False`` with a descriptive error message so Salt
    can skip loading it on non-Windows systems.

    :returns: str or tuple(bool, str)
    """
    if __grains__.get("os") == "Windows":
        return "win_gpo_drift"
    return False, "This beacon only runs on Windows."


def validate(config):
    """
    Validate the beacon configuration list before the beacon runs.

    Each entry in *config* that contains a ``key`` field must also supply
    ``vname`` (the registry value name) and ``baseline`` (the expected
    value).  Entries without a ``key`` field are treated as non-registry
    items (e.g. the built-in ``interval`` key) and are silently skipped.

    :param list config: The beacon configuration as provided by Salt.
    :returns: tuple(bool, str) — ``(True, "Valid configuration.")`` on
        success, or ``(False, <reason>)`` on the first validation failure.
    """
    if not isinstance(config, list):
        return False, "Configuration for win_gpo_drift must be a list."
    for item in config:
        if not isinstance(item, dict):
            continue
        if "key" not in item:
            continue
        if "vname" not in item:
            return (
                False,
                f"Item with key '{item['key']}' is missing required field 'vname'.",
            )
        if "baseline" not in item:
            return (
                False,
                f"Item with key '{item['key']}' is missing required field 'baseline'.",
            )
    return True, "Valid configuration."


def beacon(config):
    """
    Monitor GPO-backed Windows registry values for configuration drift.

    Iterates over each registry item in *config*, reads the live value via
    ``reg.read_value``, and emits a Salt event when the value differs from
    the declared baseline.  Optionally emits a compliant event when the
    value matches, which is useful for full audit trails.

    Configuration fields per item:

    .. code-block:: yaml

        beacons:
          win_gpo_drift:
            - interval: 300
            - hive: HKLM
              key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate'
              vname: 'DoNotConnectToWindowsUpdateInternetLocations'
              vtype: REG_DWORD      # optional, default: REG_DWORD
              baseline: 1
              report_compliant: false  # optional, default: false

    ``vtype`` controls how the baseline and live values are cast before
    comparison.  ``REG_DWORD`` values are cast to ``int``; all other types
    are cast to ``str``.

    Emitted events carry the tag ``gpo/drift/<vname>`` on drift or
    ``gpo/compliant/<vname>`` when ``report_compliant`` is ``true``.
    Spaces and backslashes in *vname* are replaced with underscores in the
    tag to keep reactor matching simple.

    :param list config: The beacon configuration as provided by Salt.
    :returns: list of event dicts, empty when no drift is detected.
    """
    ret = []

    for item in config:
        key = item.get("key")
        if not key:
            continue

        hive = item.get("hive", "HKLM")
        vname = item.get("vname")
        baseline = item.get("baseline")
        vtype = item.get("vtype", "REG_DWORD")
        report_compliant = item.get("report_compliant", False)

        try:
            reg_data = __salt__["reg.read_value"](hive, key, vname)
            current_value = reg_data.get("vdata")
        except Exception as exc:
            log.error(f"win_gpo_drift: failed to read {hive}\\{key}\\{vname}: {exc}")
            continue

        if vtype == "REG_DWORD":
            if current_value is not None:
                current_value = int(current_value)
            baseline = int(baseline)
        else:
            baseline = str(baseline)

        safe_vname = vname.replace(" ", "_").replace("\\", "_")

        if current_value != baseline:
            ret.append(
                {
                    "tag": f"gpo/drift/{safe_vname}",
                    "vname": vname,
                    "current": (
                        current_value
                        if current_value is not None
                        else "(value not set)"
                    ),
                    "expected": baseline,
                    "hive": hive,
                    "key": key,
                    "status": "drift",
                }
            )
        elif report_compliant:
            ret.append(
                {
                    "tag": f"gpo/compliant/{safe_vname}",
                    "vname": vname,
                    "current": current_value,
                    "expected": baseline,
                    "hive": hive,
                    "key": key,
                    "status": "compliant",
                }
            )

    return ret
