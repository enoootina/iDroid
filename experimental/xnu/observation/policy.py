# SPDX-License-Identifier: GPL-3.0-or-later
"""Only a disposable test guest. Compare a confirmed seed exclusion to normal on-demand startup."""
import hashlib
import json
from pathlib import Path
import sys

GUEST = Path("build/test-guest/hosted27")
REFERENCE = "2466d1c08713398ba6337b2f535eb5178c0c66c77836fb02a2cc297656cc0c90"
ROLES = ("adid", "appleidsetupd", "identityservicesd", "followupd")
CONTROL = ("apsd", "akd", "accountsd", "secd", "securityd", "trustd", "cloudd", "mobileactivationd")


def selected(policy):
    disabled, forced = set(policy["disable_jobs"]), set(policy["force_enabled"])
    return [s for s in ROLES if "com.apple."+s in disabled - forced]


def confirm():
    raw = (GUEST/"image/overlay/userland/boot-contract.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE:
        raise SystemExit("unrecognized guest launch policy")
    policy = json.loads(raw)["launch_policy"]
    for s in ROLES + CONTROL:
        print("POLICY", s, "disabled", int("com.apple."+s in policy["disable_jobs"]),
              "forced", int("com.apple."+s in policy["force_enabled"]))
    chosen = selected(policy)
    if not chosen or (GUEST/"run/data/data.img").exists():
        raise SystemExit("no verified exclusions on an unused guest")
    # Use the engine's existing migration for the explicitly excluded built-in jobs.
    # Preserve the default analytics job. Never supply a service, identity or account.
    requested = ",".join("com.apple."+s for s in ["analyticsd"]+chosen)
    (Path("build")/"observed-jobs").write_text(requested)


def stage():
    harness = Path("build/check/src/ArmCheck.java")
    code = harness.read_text()
    anchor = "        List<String> cmd = x.command(4096);"
    if code.count(anchor) != 1:
        raise ValueError("unexpected host control")
    harness.write_text(code.replace(anchor, anchor + """
        String jobs = Files.readString(new File("build/observed-jobs").toPath());
        int option = cmd.indexOf("boot-args-add=oneios-actuator=0");
        if (option < 0 || !jobs.matches("com[.]apple[.]analyticsd(,com[.]apple[.](adid|appleidsetupd|identityservicesd|followupd)){1,4}"))
            throw new IOException("unexpected test profile");
        cmd.set(option, cmd.get(option)+" oneios-enable-jobs="+jobs);
"""))


def evidence():
    data = (GUEST/"boot.txt").read_bytes()
    wanted = Path("build/observed-jobs").read_text().split(",")[1:]
    changed = []
    for s in ROLES:
        label = "com.apple." + s
        message = b"oneios-jobs: "+label.encode()+b": "
        active = (message + b"enabled in disabled.plist (it was disabled)") in data
        original = (message + b"not disabled there") in data
        if active:
            changed.append(label)
        print("MIGRATION", s, "requested", int(label in wanted), "was_disabled", int(active),
              "no_change", int(original))
    if wanted != changed or b"disabled.plist not written" in data:
        raise SystemExit("migration unconfirmed")


if __name__ == "__main__":
    {"confirm":confirm, "stage":stage, "evidence":evidence}[sys.argv[1]]()
