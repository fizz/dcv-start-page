"""The Ansible role must never make the host reach a package index.

The host installs only from a wheelhouse with `pip install --no-index`. Building the
wheelhouse (the only step that talks to an index) runs once, on the control node.
"""

import re
import shlex
from pathlib import Path

import pytest
import yaml

ROLE_DIR = Path(__file__).resolve().parent.parent / "ansible" / "roles" / "dcv_start_page"
TASK_FILES = sorted((ROLE_DIR / "tasks").glob("*.yml")) + sorted(
    (ROLE_DIR / "handlers").glob("*.yml")
)

PACKAGE_TOOL = re.compile(r"(?<![A-Za-z0-9])(pip|pip3|uv|uvx)(?![A-Za-z0-9])")
INDEX_REFERENCE = re.compile(r"index-url|index_url|://|(?<![\w-])-i(?![\w-])")
BLOCK_KEYS = ("block", "rescue", "always")
COMMAND_MODULES = {
    "command",
    "shell",
    "raw",
    "ansible.builtin.command",
    "ansible.builtin.shell",
    "ansible.builtin.raw",
}
PIP_MODULES = {"pip", "ansible.builtin.pip"}


def walk_tasks(tasks, inherited=None):
    """Yield (task, delegate_to, run_once), with block-level keywords applied."""
    inherited = inherited or {}
    for task in tasks or []:
        scope = {
            "delegate_to": task.get("delegate_to", inherited.get("delegate_to")),
            "run_once": task.get("run_once", inherited.get("run_once")),
        }
        if any(key in task for key in BLOCK_KEYS):
            for key in BLOCK_KEYS:
                yield from walk_tasks(task.get(key), scope)
            continue
        yield task, scope["delegate_to"], scope["run_once"]


def all_tasks():
    found = []
    for task_file in TASK_FILES:
        for task, delegate_to, run_once in walk_tasks(yaml.safe_load(task_file.read_text())):
            found.append((task_file.name, task, delegate_to, run_once))
    return found


def command_text(task):
    """Everything a command-style task would run, as one string (None if not a command)."""
    for module in COMMAND_MODULES:
        if module in task:
            body = task[module]
            if isinstance(body, str):
                parts = [body]
            else:
                argv = body.get("argv", [])
                parts = [argv] if isinstance(argv, str) else [str(item) for item in argv]
                parts += [str(body.get("cmd", "")), str(body.get("_raw_params", ""))]
            parts.append(str(task.get("environment", "")))
            return " ".join(parts)
    return None


def on_control_node(delegate_to):
    return delegate_to in ("localhost", "127.0.0.1")


def target_pip_invocations():
    invocations = []
    for file_name, task, delegate_to, _ in all_tasks():
        if on_control_node(delegate_to):
            continue
        for module in PIP_MODULES:
            if module in task:
                body = task[module] or {}
                invocations.append(
                    (file_name, task["name"], " ".join(map(str, body.values())), module)
                )
        text = command_text(task)
        if text is not None and PACKAGE_TOOL.search(text):
            invocations.append((file_name, task["name"], text, "command"))
    return invocations


def test_task_files_parse():
    assert TASK_FILES
    assert any(file.name == "install.yml" for file in TASK_FILES)


def test_target_installs_from_the_wheelhouse():
    invocations = target_pip_invocations()
    assert invocations, "no pip invocation on the target found; the test would be vacuous"
    assert len(invocations) == 1, f"only one pip invocation is allowed on the target: {invocations}"


@pytest.mark.parametrize("invocation", target_pip_invocations(), ids=lambda item: item[1])
def test_every_target_pip_invocation_is_offline(invocation):
    file_name, task_name, text, module = invocation
    assert module == "command", f"{file_name}: {task_name}: use command with argv, not {module}"
    tokens = shlex.split(text)
    assert "--no-index" in tokens, f"{file_name}: {task_name}: no --no-index"
    assert "--find-links" in tokens, f"{file_name}: {task_name}: no --find-links"
    assert not INDEX_REFERENCE.search(text), f"{file_name}: {task_name}: refers to an index"
    assert "PIP_INDEX" not in text and "UV_INDEX" not in text


def test_wheelhouse_build_runs_only_on_the_control_node_once():
    build_steps = []
    for file_name, task, delegate_to, run_once in all_tasks():
        text = command_text(task) or ""
        is_build = "download" in text or re.search(r"\bbuild\b", text) or "wheelhouse_pip" in text
        if not is_build:
            continue
        build_steps.append(task["name"])
        assert on_control_node(delegate_to), f"{file_name}: {task['name']} runs on the target"
        assert run_once is True, f"{file_name}: {task['name']} is not run_once"
        assert task.get("become") is False, f"{file_name}: {task['name']} uses become"
    assert len(build_steps) >= 2, f"expected the wheel build and the download: {build_steps}"


def test_download_is_wheels_only_for_the_target_platform():
    download = [task for _, task, _, _ in all_tasks() if "download" in (command_text(task) or "")]
    assert len(download) == 1
    text = command_text(download[0])
    for flag in (
        "--only-binary=:all:",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
    ):
        assert flag in text, flag


def test_no_task_sets_an_index_in_the_environment():
    for file_name, task, _, _ in all_tasks():
        environment = str(task.get("environment", ""))
        assert "INDEX" not in environment.upper(), f"{file_name}: {task['name']}"


def test_role_version_matches_the_package():
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
    pyproject = (ROLE_DIR.parents[2] / "pyproject.toml").read_text()
    package_version = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE).group(1)
    assert defaults["dcv_start_page_version"] == package_version


def test_xmlsec1_is_installed_only_in_saml_mode():
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
    assert defaults["dcv_start_page_saml_xmlsec1_packages"] == {
        "Debian": ["xmlsec1"], "RedHat": ["xmlsec1", "xmlsec1-openssl"]}
    package_tasks = [task for _, task, _, _ in all_tasks()
                     if "ansible.builtin.package" in task or "package" in task]
    assert len(package_tasks) == 1
    task = package_tasks[0]
    assert "dcv_start_page_saml_xmlsec1_packages" in task["ansible.builtin.package"]["name"]
    assert "dcv_start_page_mode == 'saml'" in task["when"]
