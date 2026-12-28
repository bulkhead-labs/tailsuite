// Everything the page says of one case's rules (rules.py). Loaded with the
// page's own modules, so the words are the page's.
async (c) => {
  const { cellSays } = await import('/matrix.mjs');
  const { rows, policyOnly, undrawnRules } = await import('/model.mjs');
  const { ruleSays, ruleRef } = await import('/words.mjs');
  const { lines } = await import('/map.mjs');
  const view = c.view, ids = (rs) => rs.map((r) => r.id);
  const paths = {};
  for (const to of ['server', 'db']) {
    for (const on of ['22/tcp', '22/udp', '22/sctp', '80/tcp', '80/udp', '80/sctp', '443/tcp', '443/udp', '443/sctp',
      '5432/tcp', '5432/udp', '5432/sctp', '0/icmp']) {
      const port = Number(on.split('/')[0]), protocol = on.split('/')[1];
      const cell = (state) => {
        const s = cellSays(view, { from: 'laptop', to, port, protocol, probe: protocol, state, cause: 'moved' }, []);
        return { label: s.rules && s.rules.label, rules: s.rules ? ids(s.rules.rules) : [],
          other: s.otherRules && [s.otherRules.label, ids(s.otherRules.rules)] };
      };
      const row = (expect, protocols, reached) => rows(view, { tests: [{
        name: 't', from: 'laptop', to, port, protocols, expect, result: expect === 'deny' ? 'FAIL' : 'PASS',
        pairs: [{ from: 'laptop', to, probe: protocol, result: expect === 'deny' ? 'FAIL' : 'PASS',
          halves: protocols.map((p) => ({ protocol: p, saw: reached.includes(p) ? 'reached' : 'blocked' })) }],
      }] })[0];
      paths[`${to}:${on}`] = {
        open: cell('open'), closed: cell('closed'), untested: cell('UNKNOWN'),
        denied: row('deny', [protocol], [protocol]).says,
        // A failed deny of both protocols names the rules of the one that got through.
        both: ['tcp', 'udp'].includes(protocol) ? row('deny', ['tcp', 'udp'], [protocol]).says : null,
        // And when both got through, each protocol's own.
        through: protocol === 'tcp' ? row('deny', ['tcp', 'udp'], ['tcp', 'udp']).says : null,
        allowed: row('allow', [protocol], [protocol]).rules,
      };
    }
  }
  const only = policyOnly(view, []);
  // The same list once each device has been pinged.
  const pings = rows(view, { tests: ['server', 'db'].map((to) => ({
    name: to, from: 'laptop', to, protocols: ['icmp'], expect: 'allow', result: 'PASS',
    pairs: [{ from: 'laptop', to, probe: 'icmp', result: 'PASS', halves: [{ protocol: 'icmp', saw: 'reached' }] }],
  })) });
  const ls = lines(view, [], only);
  return {
    paths,
    only: only.map((x) => {
      const l = ls.find((y) => y.from === x.from && y.to === x.to);
      return `${x.sentence} · ${ids(x.rules).join(', ')} · ${l.chips[l.policies.indexOf(x)].port}`;
    }),
    onlyAfterPings: policyOnly(view, pings).map((x) => x.sentence),
    lines: ls.map((l) => l.says),
    mapRules: [...new Set(ls.flatMap((l) => l.rules))],
    says: view.rules.map(ruleSays),
    refs: view.rules.map((r) => ruleRef({ ...r, comment: 'Mine.' })),
    undrawn: ids(undrawnRules(view)),
  };
}
