"""``pve_cmd_builder.unlock_and_force_delete_cmd`` — the recovery command for a
snapshot delete that did not stick (a locked guest blocks the normal delete;
the fleet-verified recovery is ``qm unlock`` first, then ``qm delsnapshot …
--force``).

The spoke runs these as LOCAL qm/pct commands on the VM's own node, so they
must not use the cluster API (pvesh has no --force). qm delsnapshot accepts
--force (verified stuck and unstuck alike); pct delsnapshot has no verified
--force, so LXC unlocks and deletes plainly rather than risk a flag the binary
rejects. The unlock is best-effort: an already-unlocked guest must not block
the delete.
"""

import shlex

import pve_cmd_builder


def test_recovery_qemu_unlocks_then_force_deletes():
    assert pve_cmd_builder.unlock_and_force_delete_cmd(
        101094, "qemu", "lms-4f87f6-20261128002013") == (
        "qm unlock 101094 2>/dev/null || true; "
        "qm delsnapshot 101094 lms-4f87f6-20261128002013 --force")


def test_recovery_container_unlocks_and_deletes_without_force():
    # pct delsnapshot has no verified --force: unlocking is still the recovery
    # that matters, and an unsupported flag would turn the delete into an error.
    cmd = pve_cmd_builder.unlock_and_force_delete_cmd(105, "lxc", "lm-prepatch-20261128")
    assert cmd.startswith("pct unlock 105 ")
    assert "pct delsnapshot 105 lm-prepatch-20261128" in cmd
    assert "--force" not in cmd


def test_recovery_quotes_the_snapshot_name():
    cmd = pve_cmd_builder.unlock_and_force_delete_cmd(1, "qemu", "weird name")
    assert shlex.quote("weird name") + " --force" in cmd


def test_recovery_does_not_use_the_cluster_api():
    # qm/pct only see guests on the local node; pvesh would run anywhere but
    # takes no --force. The recovery must be the local CLI pair, in that order.
    cmd = pve_cmd_builder.unlock_and_force_delete_cmd(7, "qemu", "snap-1")
    assert "pvesh" not in cmd
    assert cmd.index("unlock") < cmd.index("delsnapshot")