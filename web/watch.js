/**
 * What you see while a repository is being read. Every page on the wall is a file
 * that Heimdall downloaded, drawn from its real line lengths, and the red lines are
 * the ones the checks flagged. Nothing here is decoration: no file, no page.
 */
(() => {
  const GOLD = '#9a7412';
  const PAPER = '#fdf4dc';
  const INK = '#2a2008';
  const RED = '#c8261b';
  const PAGE = 58;
  const GAP = 9;
  const LINE = 2.3;
  const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
  const ease = t => 1 - (1 - t) ** 3;
  const back = t => 1 + 2.2 * (t - 1) ** 3 + 1.2 * (t - 1) ** 2;

  window.HeimdallWatch = class {
    constructor(cancel) {
      this.root = document.createElement('div');
      this.root.className = 'watch';
      this.root.tabIndex = -1;
      this.root.setAttribute('role', 'dialog');
      this.root.setAttribute('aria-modal', 'true');
      this.root.setAttribute('aria-label', 'Reading the repository');
      const add = (name, into = this.root) => into.appendChild(document.createElement(name));
      this.canvas = add('canvas');
      this.canvas.setAttribute('aria-hidden', 'true');
      const words = add('div');
      words.className = 'watch-words';
      this.big = add('strong', words);
      this.small = add('span', words);
      this.small.setAttribute('role', 'status');
      const stop = add('button');
      stop.type = 'button';
      stop.textContent = 'Cancel';
      stop.onclick = cancel;
      this.pages = [];
      this.waiting = [];
      this.shown = 0;
      this.time = 0;
      this.next = 0;
      this.say('Opening', 'finding the files');
      document.body.append(this.root);
      document.body.style.overflow = 'hidden';
      this.root.focus();
      this.before = performance.now();
      this.loop = now => {
        if (!this.root.isConnected) return;
        const dt = clamp((now - this.before) / 1000, 0, 0.05);
        this.before = now;
        this.tick(dt);
        requestAnimationFrame(this.loop);
      };
      requestAnimationFrame(this.loop);
    }

    say(big, small) {
      this.big.textContent = big;
      this.small.textContent = small;
    }

    /** A file has arrived. It waits its turn, so that even a fast connection can be followed. */
    read(path, content, total) {
      this.total = total;
      const rows = content.split('\n');
      const every = Math.max(1, Math.ceil(rows.length / 64));
      const lines = [];
      for (let i = 0; i < rows.length; i += every) {
        const text = rows[i];
        const start = text.length - text.trimStart().length;
        lines.push([Math.min(0.7, start / 80), Math.min(1, text.trim().length / 72)]);
      }
      this.waiting.push({ path, lines, every, born: 0, flags: [], height: Math.max(16, lines.length * LINE + 8) });
    }

    /** Puts a page in the shortest column, starting from the middle of the wall. */
    place(page) {
      const across = Math.ceil(Math.max(innerWidth, innerHeight) * 1.25 / (PAGE + GAP));
      if (!this.columns) this.columns = Array.from({ length: across }, (_, i) => ({ i, y: Math.abs(i - (across - 1) / 2) * 13 + ((i * 37) % 5) * 9 }));
      const column = this.columns.reduce((a, b) => (b.y < a.y ? b : a));
      page.x = (column.i - (this.columns.length - 1) / 2) * (PAGE + GAP);
      page.y = column.y;
      column.y += page.height + GAP;
      page.born = this.time;
      this.pages.push(page);
    }

    /** Marks what the checks found, waits until everybody has seen it, then opens onto the report. */
    async finish(findings, problems, open) {
      this.found = findings;
      while (this.waiting.length) await this.pause(60);
      await this.pause(450);
      if (this.gone) return;
      this.verdict = this.time;
      let late = 0;
      for (const finding of findings) {
        const page = this.pages.find(p => p.path === finding.evidence);
        if (!page) continue;
        if (!page.flagged) page.flagged = this.time + (late += 0.09);
        page.flags.push(Math.floor(Math.max(0, (finding.line || 1) - 1) / page.every));
      }
      this.say(problems === 1 ? '1 problem' : `${problems} problems`, this.pages.some(p => p.flagged) ? 'the red lines are where to look' : 'opening the report');
      await this.pause(1900);
      if (this.gone) return;
      // The trident from the opening screen, cut out of the gold, grows until it is the whole window.
      const splash = document.querySelector('.intro-aperture').cloneNode(true);
      splash.removeAttribute('style');
      splash.setAttribute('class', 'watch-aperture');
      splash.querySelector('mask').id = 'watchMask';
      splash.querySelector(':scope > rect').setAttribute('mask', 'url(#watchMask)');
      const cut = splash.querySelector('g > g');
      cut.querySelector('animateTransform').remove();
      cut.setAttribute('transform', 'scale(0)');
      this.root.append(splash);
      this.root.classList.add('closing');
      await this.pause(260);
      open();
      const from = this.time;
      this.each = () => {
        const t = clamp((this.time - from) / 0.75);
        cut.setAttribute('transform', `scale(${t < 0.35 ? ease(t / 0.35) : 1 + 47 * ((t - 0.35) / 0.65) ** 3})`);
      };
      await this.pause(760);
      this.stop();
    }

    /** Waits in the wall's own time. */
    pause(ms) {
      const until = this.time + ms / 1000;
      return new Promise(done => (this.waits ??= []).push({ until, done }));
    }

    stop() {
      this.gone = true;
      this.root.remove();
      this.waits?.forEach(w => w.done());
    }

    tick(dt) {
      this.time += dt;
      const ready = this.waits?.filter(w => w.until <= this.time) ?? [];
      if (ready.length) {
        this.waits = this.waits.filter(w => w.until > this.time);
        ready.forEach(w => w.done());
      }
      // Never slower than three seconds for the lot.
      const beat = Math.min(0.055, 3 / Math.max(1, this.total ?? 1));
      while (this.waiting.length && this.time >= this.next) {
        const page = this.waiting.shift();
        this.place(page);
        this.shown++;
        this.say(`${this.shown} of ${this.total}`, page.path);
        this.next = Math.max(this.next + beat, this.time);
      }
      this.each?.();
      this.draw(dt);
    }

    draw(dt) {
      const ratio = Math.min(devicePixelRatio, 2);
      const [w, h] = [innerWidth, innerHeight];
      if (this.canvas.width !== Math.round(w * ratio)) this.canvas.width = Math.round(w * ratio);
      if (this.canvas.height !== Math.round(h * ratio)) this.canvas.height = Math.round(h * ratio);
      const pen = this.canvas.getContext('2d');
      pen.setTransform(ratio, 0, 0, ratio, 0, 0);
      pen.fillStyle = GOLD;
      pen.fillRect(0, 0, w, h);
      // The wall leans back and is always a little on the move. It climbs as pages are added.
      const tall = this.columns ? Math.min(...this.columns.map(c => c.y)) : 0;
      const fit = Math.max(1, Math.min(w, h) / 560) * 1.12;
      let goal = { climb: Math.max(0, tall - h * 0.52), aside: 0, size: fit };
      const found = this.verdict ? this.pages.filter(p => p.flags.length) : [];
      if (found.length) {
        // Steps back or in until every marked page is in view.
        const [x, y] = [found.map(p => p.x + PAGE / 2), found.map(p => p.y + p.height / 2)];
        const [wide, high] = [Math.max(...x) - Math.min(...x) + 150, Math.max(...y) - Math.min(...y) + 230];
        goal = { climb: (Math.max(...y) + Math.min(...y)) / 2 - (h * 0.2) / fit, aside: -(Math.max(...x) + Math.min(...x)) / 2, size: Math.min(fit * 1.35, w / wide, (h * 0.8) / high) };
        goal.climb = (Math.max(...y) + Math.min(...y)) / 2 - (h * 0.16) / goal.size;
      }
      this.view ??= { ...goal };
      for (const key in goal) this.view[key] += (goal[key] - this.view[key]) * (1 - Math.exp(-dt * 2.6));
      const { size } = this.view;
      pen.translate(w / 2, h * 0.2);
      pen.transform(0.94 * size, -0.2 * size, 0.24 * size, 0.92 * size, 0, 0);
      pen.translate(this.view.aside + Math.sin(this.time * 0.35) * 7, -this.view.climb - 40);
      for (const page of this.pages) if (!page.flagged) this.page(pen, page);
      for (const page of this.pages) if (page.flagged) this.page(pen, page);
    }

    page(pen, page) {
      const age = this.time - page.born;
      const came = back(clamp(age / 0.4));
      const quiet = this.verdict ? ease(clamp((this.time - this.verdict) / 0.5)) : 0;
      const hit = page.flagged ? clamp((this.time - page.flagged) / 0.45) : 0;
      const lift = page.flagged ? back(hit) * (hit > 0 ? 1 : 0) : 0;
      pen.save();
      pen.translate(page.x + PAGE / 2, page.y + page.height / 2 + (1 - came) * 60);
      pen.scale(came * (1 + lift * 0.32), came * (1 + lift * 0.32));
      pen.rotate((1 - came) * 0.3 + lift * 0.05);
      pen.translate(-PAGE / 2, -page.height / 2);
      const faint = page.flagged ? 1 : 1 - quiet * 0.8;
      pen.globalAlpha = 0.28 * faint * clamp(age * 5);
      pen.fillStyle = '#3c2c02';
      pen.fillRect(3 + lift * 5, 4 + lift * 8, PAGE, page.height);
      pen.globalAlpha = faint * clamp(age * 5);
      pen.fillStyle = PAPER;
      pen.fillRect(0, 0, PAGE, page.height);
      const written = age * 170;
      page.lines.forEach(([start, long], i) => {
        const done = clamp(written - i * 1.5);
        if (!long || !done) return;
        const flagged = hit > 0 && page.flags.includes(i);
        pen.fillStyle = INK;
        pen.globalAlpha = faint * clamp(age * 5) * (page.flagged && hit ? 0.42 : 0.8);
        const x = 5 + start * (PAGE - 10);
        pen.fillRect(x, 4 + i * LINE, Math.min(PAGE - 5 - x, long * (PAGE - 10)) * done, LINE * 0.52);
        if (flagged) {
          pen.globalAlpha = 1;
          pen.fillStyle = RED;
          pen.fillRect(-4, 4 + i * LINE - 2.6, (PAGE + 8) * ease(hit), 6.4);
        }
      });
      pen.restore();
    }
  };
})();
