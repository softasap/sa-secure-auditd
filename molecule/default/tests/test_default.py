import os

import testinfra.utils.ansible_runner

testinfra_hosts = testinfra.utils.ansible_runner.AnsibleRunner(
    os.environ['MOLECULE_INVENTORY_FILE']).get_hosts('all')


def test_hosts_file(host):
    f = host.file('/etc/hosts')

    assert f.exists
    assert f.user == 'root'
    assert f.group == 'root'


# NOTE: 'root' below mirrors defaults/main.yml auditd_log_group —
# update both together.


def test_auditd_package_installed(host):
    pkg = host.package('auditd')

    assert pkg.is_installed


def test_auditd_service_enabled_and_running(host):
    svc = host.service('auditd')

    assert svc.is_enabled
    assert svc.is_running


def test_auditd_config_managed_line(host):
    f = host.file('/etc/audit/auditd.conf')

    assert f.exists
    assert f.contains('^log_group = root')


# NOTE: testinfra tests run via `pytest` against the molecule inventory.
# They require the paramiko package (in pyproject.toml) and resolvable
# SSH targets — prefer the ansible verifier (verify.yml) which runs
# inside the molecule inventory context.
