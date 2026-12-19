"""Budget module first-run initialization.

Grants the budget_admin role to the existing admin@orange-tme.com account
at first run/install. This is the BOOTSTRAP for the budget module.

The admin@orange-tme.com account already exists (created via /auth/setup).
This script grants it the budget_admin role, making it the first budget_admin.

Global admins implicitly pass all budget_admin gates (handled in
resolve_effective_permissions in access.py).
"""
import json
import logging
import os

from security.encryption import hub_encryption

logger = logging.getLogger("lm.budget_init")


def bootstrap_budget_admin(hub=None):
    """Grant budget_admin role to admin@orange-tme.com at first run.

    When *hub* is provided and carries a mutable ``system_state`` dict,
    the update is applied in-memory (no disk I/O).  When *hub* is ``None``
    the legacy encrypted-disk path is preserved for standalone invocation.

    Args:
        hub: The hub instance (optional).  When present the update is
             applied directly to ``hub.state.system_state``.

    Returns:
        bool: True if bootstrap was applied, False if already done.
    """
    # Fast path: hub carries a mutable system_state dict → in-memory update.
    if hub is not None:
        state = getattr(hub, "state", None)
        if state is None:
            logger.debug("hub.state missing — skipping in-memory bootstrap")
            return False
        system_state = getattr(state, "system_state", None)
        if not isinstance(system_state, dict):
            logger.debug("hub.state.system_state not a dict — skipping in-memory bootstrap")
            return False

        global_config = system_state.get("global_config", {})
        if global_config.get("budget_module_initialized"):
            logger.debug("budget module already initialized — skipping bootstrap")
            return False

        # Locate admin@orange-tme.com (exact key or case-insensitive match).
        users = system_state.get("users", {})
        admin_user = users.get("admin@orange-tme.com")
        if admin_user is None:
            for _uid, _u in users.items():
                if isinstance(_u, dict):
                    if _u.get("email", "").lower() == "admin@orange-tme.com" or \
                       _u.get("username", "").lower() == "admin@orange-tme.com":
                        admin_user = _u
                        break

        if admin_user is None:
            logger.debug("admin@orange-tme.com not found — skipping bootstrap")
            return False

        # Grant budget_admin role
        if "permissions" not in admin_user:
            admin_user["permissions"] = {}
        admin_user["permissions"]["budget_admin"] = True
        system_state["users"] = users

        # Mark the budget module as initialized
        global_config["budget_module_initialized"] = True
        system_state["global_config"] = global_config

        # Persist to disk if the state object supports it
        if hasattr(state, "save_state"):
            try:
                state.save_state()
            except Exception:  # noqa: BLE001
                pass
        elif hasattr(state, "mark_dirty"):
            try:
                state.mark_dirty()
            except Exception:  # noqa: BLE001
                pass
        elif hasattr(state, "save_state_now"):
            try:
                import asyncio
                asyncio.get_running_loop().create_task(state.save_state_now())
            except Exception:  # noqa: BLE001
                pass

        logger.info("budget module bootstrapped: admin@orange-tme.com granted budget_admin role")
        return True

    # Legacy disk path: hub is None → read/write encrypted state file.
    state_dir = os.environ.get("LM_STATE_DIR", "/var/lib/lm/state")
    if not os.path.exists(state_dir):
        state_dir = os.path.expanduser("~/.local/share/lm/state")

    state_paths = [
        os.path.join(state_dir, "system.json"),
        os.path.join(state_dir, "system.json.bak"),
    ]

    state_file = None
    for path in state_paths:
        if os.path.exists(path) and os.path.getsize(path) > 0:
            state_file = path
            break

    if not state_file:
        logger.debug("No system state file found — skipping budget bootstrap")
        return False

    raw = open(state_file, "rb").read()
    try:
        data = json.loads(hub_encryption.decrypt(raw))
    except Exception:
        try:
            data = json.loads(raw)
        except Exception:
            logger.debug("Could not parse state file — skipping budget bootstrap")
            return False

    global_config = data.get("global_config", {})
    if global_config.get("budget_module_initialized"):
        logger.debug("Budget module already initialized — skipping bootstrap")
        return False

    users = data.get("users", {})
    admin_user = users.get("admin@orange-tme.com")

    if admin_user is None:
        logger.debug("admin@orange-tme.com not found — skipping budget bootstrap")
        return False

    if "permissions" not in admin_user:
        admin_user["permissions"] = {}
    admin_user["permissions"]["budget_admin"] = True
    users["admin@orange-tme.com"] = admin_user

    global_config["budget_module_initialized"] = True
    data["global_config"] = global_config

    with open(state_file, "wb") as f:
        f.write(hub_encryption.encrypt(json.dumps(data)))

    logger.info("Budget module bootstrapped: admin@orange-tme.com granted budget_admin role")
    return True


if __name__ == "__main__":
    bootstrap_budget_admin()
