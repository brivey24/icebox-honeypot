// The fake computer, in JavaScript. A line-for-line twin of honeypot/shell.py.
// It never runs anything: "files" are entries in an object.
const Icebox = (() => {
  function splitOutsideQuotes(text, separators) {
    const pieces = []; let current = '', quote = '', sep = '', i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (quote) { if (ch === quote) quote = ''; }
      else if (ch === '"' || ch === "'") quote = ch;
      else {
        const hit = separators.find(s => text.startsWith(s, i));
        if (hit) { pieces.push([sep, current.trim()]); current = ''; sep = hit; i += hit.length; continue; }
      }
      current += ch; i++;
    }
    pieces.push([sep, current.trim()]);
    return pieces;
  }
  const wordsOf = t => (t.match(/"[^"]*"|'[^']*'|[^\s"']+/g) || [])
    .map(w => '"\''.includes(w[0]) && w.length > 1 ? w.slice(1, -1) : w);

  class FakeShell {
    constructor(world) {
      this.world = world; this.files = { ...world.files }; this.dirs = new Set(world.dirs);
      this.cwd = '/root'; this.history = []; this.closed = false; this.ok = true;
    }
    path(p) {
      if (p === '~' || p.startsWith('~/')) p = '/root' + p.slice(1);
      if (!p.startsWith('/')) p = this.cwd + '/' + p;
      const parts = [];
      for (const x of p.split('/')) { if (x === '..') parts.pop(); else if (x && x !== '.') parts.push(x); }
      return '/' + parts.join('/');
    }
    children(folder) {
      const pre = folder === '/' ? '/' : folder + '/';
      return [...new Set([...Object.keys(this.files), ...this.dirs]
        .filter(p => p.startsWith(pre) && p !== folder).map(p => p.slice(pre.length).split('/')[0]))].sort();
    }
    has(p) { return Object.hasOwn(this.files, p); }
    fail(m) { this.ok = false; return m; }
    run(line) {
      this.history.push(line);
      const outputs = [];
      for (const [sep, part] of splitOutsideQuotes(line, ['&&', '||', ';'])) {
        if (!part) continue;
        if ((sep === '&&' && !this.ok) || (sep === '||' && this.ok)) continue;
        this.ok = true;
        let out = this.one(part);
        if (out === null) out = this.fail(`-bash: ${wordsOf(part)[0]}: command not found`);
        if (out) outputs.push(out);
        if (this.closed) break;
      }
      return outputs.join('\n');
    }
    one(part) {
      part = part.replace(/\s*(2>&1|[12&]?>\s*\/dev\/null)/g, '').trim().replace(/&+$/, '').trim();
      const pipes = splitOutsideQuotes(part, ['|']).map(p => p[1]);
      const redirect = splitOutsideQuotes(pipes.at(-1), ['>>', '>']);
      let target = null;
      if (redirect.length === 2) { pipes[pipes.length - 1] = redirect[0][1]; target = redirect[1]; }
      let out = pipes[0] ? this.simple(pipes[0]) : '';
      if (out === null) return null;
      for (const p of pipes.slice(1)) { out = this.filter(p, out); if (out === null) return null; }
      if (target) {
        const where = this.path(target[1]), old = this.has(where) ? this.files[where] : '';
        this.files[where] = target[0] === '>>' && old ? old + '\n' + out : out;
        return '';
      }
      return out;
    }
    filter(part, text) {
      const w = wordsOf(part); if (!w.length) return text;
      const lines = text.split('\n');
      if (w[0] === 'grep') {
        const needle = (w.slice(1).filter(a => !a.startsWith('-'))[0] || '').toLowerCase();
        return lines.filter(l => l.toLowerCase().includes(needle)).join('\n');
      }
      if (w[0] === 'head' || w[0] === 'tail') {
        const m = w.slice(1).map(a => a.match(/^-?n?(\d+)$/)).find(Boolean), n = m ? +m[1] : 10;
        return (w[0] === 'head' ? lines.slice(0, n) : n ? lines.slice(-n) : []).join('\n');
      }
      if (w[0] === 'wc') return String(lines.length);
      if (w[0] === 'sh' || w[0] === 'bash') return '';
      return null;
    }
    simple(part) {
      const w = wordsOf(part); if (!w.length) return '';
      let cmd = w[0];
      const args = w.slice(1).filter(a => !a.startsWith('-')), flags = w.slice(1).filter(a => a.startsWith('-')).join('');
      if (cmd === 'sudo') return this.simple(part.slice(4).trim());
      if (Object.hasOwn(this.world.aliases, cmd)) cmd = this.world.aliases[cmd];
      if (Object.hasOwn(this.world.static, cmd)) return this.world.static[cmd];
      switch (cmd) {
        case 'uname': return flags.includes('a') ? 'Linux icebox-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux' : 'Linux';
        case 'pwd': return this.cwd;
        case 'echo': return w.slice(1).join(' ');
        case 'exit': case 'logout': this.closed = true; return 'logout';
        case 'cd': {
          const where = this.path(args[0] || '~');
          if (!this.dirs.has(where)) return this.fail(`-bash: cd: ${args[0]}: No such file or directory`);
          this.cwd = where; return '';
        }
        case 'ls': return this.ls(args[0] || '.', flags);
        case 'cat': case 'less': case 'more': case 'head': case 'tail': return this.cat(args);
        case 'grep': if (args.length >= 2) return this.filter('grep ' + args[0], this.cat(args.slice(1))); return null;
        case 'history':
          if (flags.includes('c')) { this.history = []; return ''; }
          return this.history.map((h, i) => `${String(i + 1).padStart(5)}  ${h}`).join('\n');
        case 'wget': case 'curl': return this.download(cmd, args, flags);
        case 'mkdir': args.forEach(a => this.dirs.add(this.path(a))); return '';
        case 'touch': args.forEach(a => { const p = this.path(a); if (!this.has(p)) this.files[p] = ''; }); return '';
        case 'rm': return this.rm(args, flags);
        case 'chmod': case 'chown': case 'useradd': case 'adduser': case 'export': case 'unset': case 'kill': case 'pkill': case 'sleep': return '';
        case 'crontab': return flags.includes('l') ? '0 3 * * * /var/backups/nightly.sh' : '';
      }
      if (cmd.startsWith('./') || cmd.startsWith('/tmp/'))
        return this.has(this.path(cmd)) ? '' : this.fail(`-bash: ${cmd}: No such file or directory`);
      return null;
    }
    ls(target, flags) {
      const where = this.path(target);
      if (this.has(where)) return target;
      if (!this.dirs.has(where)) return this.fail(`ls: cannot access '${target}': No such file or directory`);
      const names = this.children(where).filter(n => flags.includes('a') || !n.startsWith('.'));
      if (!flags.includes('l')) return names.join('  ');
      return names.map(n => {
        const full = this.path(where + '/' + n), dir = this.dirs.has(full);
        return `${dir ? 'drwxr-xr-x' : '-rw-r--r--'} 1 root root ${String(dir ? 4096 : this.files[full].length).padStart(6)} Dec 22 06:40 ${n}`;
      }).join('\n');
    }
    cat(names) {
      return names.map(n => {
        const p = this.path(n);
        if (this.has(p)) return this.files[p];
        return this.fail(`cat: ${n}: ${this.dirs.has(p) ? 'Is a directory' : 'No such file or directory'}`);
      }).join('\n');
    }
    rm(names, flags) {
      const out = [];
      for (const n of names) {
        const where = this.path(n);
        if (this.dirs.has(where) && !flags.includes('r')) { out.push(this.fail(`rm: cannot remove '${n}': Is a directory`)); continue; }
        const inside = where === '/' ? '/' : where + '/';
        const gone = Object.keys(this.files).filter(f => f === where || f.startsWith(inside));
        if (!gone.length && !this.dirs.has(where) && !flags.includes('f')) out.push(this.fail(`rm: cannot remove '${n}': No such file or directory`));
        gone.forEach(f => delete this.files[f]);
        this.dirs = new Set([...this.dirs].filter(d => d !== where && !d.startsWith(inside))); this.dirs.add('/');
        if (!this.dirs.has(this.cwd)) this.cwd = '/';
      }
      return out.join('\n');
    }
    download(cmd, args, flags) {
      const url = args.find(a => a.includes('.'));
      if (!url) return this.fail(`${cmd}: missing URL`);
      const name = url.replace(/\/+$/, '').split('/').at(-1) || 'index.html';
      if (cmd === 'curl' && !flags.includes('O') && !flags.includes('o')) return '';
      this.files[this.path(name)] = '\u007fELF';
      return cmd === 'wget' ? `'${name}' saved [184320/184320]` : '';
    }
  }
  const classify = (rules, command) => rules.rules.filter(r => new RegExp(r.re, 'i').test(command))
    .map(({ stage, id, name, why }) => ({ stage, id, name, why }));
  return { FakeShell, classify };
})();
if (typeof module !== 'undefined') module.exports = Icebox;
