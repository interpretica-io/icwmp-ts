#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'icwmp-ts')
GROUPS = ['host-baseline', 'deployment', 'cr', 'soap', 'transfer', 'sysmngr']

C = 'icwmpd ended: '


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED. Every FAILED entry is a
    finding of docs/findings-intake.md."""
    if group == 'host-baseline':
        return HOST.get(test, [])
    if test == 'cr_slow' and a['conns'] != '1':
        # no fix branch: both builds (I-3)
        return ['the CR port gives the ACS no answer within 20 s while a '
                'client holds %s idle connections' % a['conns']]
    if a.get('build') != 'vuln':
        return []
    if test == 'cr_lockout' and a['trickle_ms'] != '0':
        return ['the CR port refuses the ACS while a client without '
                'credentials connects once each %s ms' % a['trickle_ms']]
    if test == 'ns_prefix' and a['xmlns_first'] == 'FALSE':
        if a['san'] == 'asan':
            return [C + 'AddressSanitizer heap-buffer-overflow READ in '
                    'xml_recreate_namespace']
        # without ASan the read finds no ':' and the SOAP prefix stays unset
        return ['icwmpd answers a GetRPCMethods with a Fault when a '
                'qualified Envelope attribute holds the SOAP URI']
    if test == 'spv_lists' and a['n_lists'] != '1':
        return ['one SetParameterValues grows icwmpd past 256 MB']
    if test == 'cdu_ops' and a['n_ops'] != '1':
        return ['DUStateChangeComplete holds more results than operations']
    if test == 'activate_args' and a['arg'] == 'config_scope':
        return ['Activate() runs a shell command from '
                'X_IOWRT_EU_ConfigScope as uid 0']
    if test == 'activate_args' and a['arg'] == 'user_message':
        return ['Activate() writes a line of the caller into the crontab '
                'of root']
    if test == 'activate_args' and a['arg'] == 'keep_flag':
        return ['Activate() gives the activate handler a KeepConfig that '
                'atoi() reads as 0']
    if test == 'activate_args' and a['arg'] == 'quote_message':
        return ['Activate() breaks the quoting of a UserMessage with a '
                'quote']
    if test == 'activate_args' and a['arg'] == 'long_message':
        return ['Activate() writes a crontab line that a long UserMessage '
                'cuts']
    if test == 'download_stall' and a['server'] == 'tarpit':
        return ['a download from a file server that sends no data holds '
                'icwmpd past 90 s']
    return []


class Alt:
    """Several expected results of one iteration (a race)."""
    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


# Findings of the host baseline on the lab host (the IUT agent), from the
# run of 2026-12-21, the same in the full run of 2026-12-23: files of the
# lab distribution, not of the DUT.
HOST = {
    'account_integrity': ['fs.owner: /usr/bin'],
    'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
}


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="icwmp-ts" type="package">\n'
         '    <objective>IOPSYS icwmp: the TR-069 CPE from the ACS and '
         'the WAN</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check Docker, make the DUT network and its peers, '
         'check the agent topology</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the peers and the DUT network</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())
