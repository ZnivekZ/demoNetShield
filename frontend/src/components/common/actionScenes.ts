// Geometría SVG local de Bitácora. Los dibujos sólo combinan trazos constantes.
// Los textos y datos de la aplicación se renderizan por separado en React.
export type ActionState = 'proceso' | 'exito' | 'error' | 'cancelado';
export type Scene = 'fibot' | 'report' | 'digest' | 'diagnosis' | 'support' | 'search';

const paper = 'var(--paper)', wash = 'var(--wash)', side = 'var(--side)', shade = 'var(--shade)',
  ink = 'var(--line)', accent = 'var(--accent)', signal = 'var(--signal)';
const many = (n: number, draw: (index: number) => string) => Array.from({ length: n }, (_, i) => draw(i)).join('');
const group = (transform: string, content: string) => `<g transform="${transform}">${content}</g>`;
const at = (x: number, y: number, content: string, scale = 1) => group(`translate(${x} ${y}) scale(${scale})`, content);
const path = (d: string, fill = 'none', a = '') => `<path d="${d}" fill="${fill}" ${a}/>`;
const rect = (x: number, y: number, w: number, h: number, fill = 'none', r = 0, a = '') => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${fill}" ${a}/>`;
const dot = (x: number, y: number, r: number, c = accent, a = '') => `<circle cx="${x}" cy="${y}" r="${r}" fill="${c}" ${a}/>`;
const ellipse = (x: number, y: number, rx: number, ry: number, c: string, a = '') => `<ellipse cx="${x}" cy="${y}" rx="${rx}" ry="${ry}" fill="${c}" ${a}/>`;
const thin = 'stroke-width=".85"', bold = 'stroke-width="2.2" stroke="var(--accent)"';
const motion = (name: string, content: string, delay = 0) => `<g class="bo-move bo-${name}" style="animation-delay:${delay}s">${content}</g>`;
const diamond = (w: number, d: number) => `M0 0l${-w} ${-w / 2} ${d} ${-d / 2} ${w} ${w / 2}Z`;
const footprint = (w: number, d: number) => at(-7, 5, path(diamond(w + 4, d + 6), 'var(--shadow)', 'stroke="none"'));
const box = (w: number, d: number, h: number, left = side, right = wash, top = paper) =>
  path(`M0 0l${-w} ${-w / 2}v${-h}l${w} ${w / 2}Z`, left) +
  path(`M0 0l${d} ${-d / 2}v${-h}L0 ${-h}Z`, right) +
  at(0, -h, path(diamond(w, d), top));
const front = (w: number, h: number, content: string) => group(`matrix(1 .5 0 1 ${-w} ${-h - w / 2})`, content);
const right = (h: number, content: string) => group(`matrix(1 -.5 0 1 0 ${-h})`, content);
const flat = (w: number, h: number, content: string) => group(`matrix(1 .5 1 -.5 ${-w} ${-w / 2 - h})`, content);
const louvers = (x: number, y: number, n: number, h: number) => at(x, y, many(n, i => path(`M${i * 3} 0v${h}`, 'none', thin)));
const lamp = (x: number, y: number, i = 0) => dot(x, y, 2.2, accent, 'stroke="none"') + motion('blink', dot(x, y, 2.6, signal, 'stroke="none"'), -i * .72);
const node = (x: number, y: number) => dot(x, y, 5, paper, bold) + dot(x, y, 2, accent, 'stroke="none"');

function wire(d: string, seconds = 3, delay = -.7) {
  const head = path('M-14 0H0', 'none', 'stroke="var(--signal)" stroke-width="3"') +
    dot(0, 0, 9, signal, 'stroke="none" opacity=".22"') + dot(0, 0, 4, signal, 'stroke="var(--paper)" stroke-width="1.6"');
  return path(d, 'none', bold) + `<g class="bo-move bo-flow" style="offset-path:path('${d}');animation-duration:${seconds}s;animation-delay:${delay}s">${head}</g>`;
}

function grid() {
  return `<g stroke="var(--grid)" stroke-width=".85">` +
    many(4, i => at(i % 2 ? 442 : 38, i < 2 ? 48 : 255, path('M-5 0H5M0-5V5'))) +
    '<g stroke-dasharray="3 6">' + many(8, i => at(i * 24, i * 12, path('M36 165l216 -108')) + at(-i * 24, i * 12, path('M444 165 228 57'))) +
    path('M16 171 240 59 464 171 240 283Z') + '</g></g>';
}

function rack(n = 5) {
  const h = n * 16 + 16;
  return footprint(72, 58) + box(72, 58, h) +
    right(h, rect(5, 6, 48, h - 13, 'none', 1, thin) + louvers(10, 13, 13, h - 28)) +
    flat(72, h, rect(6, 6, 60, 46, wash, 0, thin) + louvers(15, 14, 8, 30)) +
    front(72, h, rect(4, 4, 64, h - 9, shade, 2) + many(n, i => at(7, 7 + i * 16,
      rect(0, 0, 58, 14, i % 2 ? wash : paper, 1) + louvers(4, 4, 6, 6) +
      rect(26, 5, 12, 4, side, 1, thin) + lamp(46, 7, i) + dot(53, 7, 1.6, ink, 'stroke="none"'))));
}

function database() {
  return ellipse(-6, 3, 44, 21, 'var(--shadow)', 'stroke="none"') + many(3, i => at(0, -i * 22,
    path('M-42 -23v22a42 19 0 0 0 84 0v-22Z', i === 1 ? side : wash) +
    ellipse(0, -23, 42, 19, paper) + path('M-35 -9v14m4-12V8m4-13v14', 'none', thin) + lamp(24, 3, i))) +
    ellipse(0, -67, 32, 13, wash, thin);
}

function terminal(laptop = false, check = false) {
  const display = front(88, 63, rect(0, 0, 88, 63, wash, 4) + rect(5, 5, 78, 48, paper, 2) + dot(44, 58, 1.3, ink) +
    (check ? dot(44, 29, 16, side) + path('M35 29l7 7 12-15', 'none', bold) :
      path('M12 14h25m-25 5h17M12 44h62', 'none', thin) + path('M12 37h11l5-8 7 11 8-19 7 13h8l6-7h11', 'none', bold) + lamp(64, 27)));
  return footprint(94, 45) + (laptop ?
    box(93, 45, 5) + flat(93, 5, rect(30, 3, 32, 11, wash, 1) + many(4, j => many(12, i => rect(6 + i * 7, 17 + j * 6, 5, 4, side, 0, thin)))) +
    at(43, -27, box(88, 4, 63) + display) :
    at(-15, -8, box(43, 24, 4) + at(-15, -9, box(16, 9, 24))) +
    at(5, -28, box(88, 6, 63) + display) + at(-12, 8, box(62, 17, 3) + flat(62, 3, many(3, j => path(`M4 ${4 + j * 4}h54`, 'none', thin)) + louvers(5, 3, 18, 10))));
}

function page(w = 78, h = 99, chart = false) {
  return path(`M0 0H${w - 16}l16 16V${h}H0Z`, paper) + path(`M${w - 16} 0v16h16Z`, side) +
    rect(9, 11, w * .4, 5, accent, 0, 'stroke="none"') +
    many(3, i => path(`M10 ${26 + i * 6}h${w - 22 - (i === 2 ? 13 : 0)}`, 'none', thin)) +
    (chart ? many(5, i => rect(11 + i * (w - 20) / 5, h - 15 - [11, 22, 16, 30, 25][i], (w - 22) / 7, [11, 22, 16, 30, 25][i], i === 3 ? accent : side, 0, thin)) +
      path(`M8 ${h - 14}h${w - 16}`) : many(4, i => path(`M10 ${51 + i * 7}h${w - 20 - (i === 3 ? 20 : 1)}`)));
}

function folder() {
  return footprint(78, 37) + box(78, 37, 52) + at(24, -12, front(68, 85, page(68, 85))) +
    at(14, -7, front(68, 78, page(68, 78))) + front(78, 52, path('M0 52V-6h30l6 6h42v52Z', side) +
      rect(11, 12, 32, 11, paper, 1) + path('M17 17h19'));
}
const tree = ellipse(0, 0, 11, 5, 'var(--shadow)', 'stroke="none"') + path('M0 0v-16', 'none', bold) +
  path('M-9-17C-9-26-4-42 0-42S9-26 9-17C9-7-9-7-9-17Z', wash) + path('M0-30v22m0-11 4-5m-4 3-4-4', 'none', thin);
const grove = at(0, 0, tree) + at(23, 11, tree, .78) + at(44, 22, tree, .95);

function building() {
  return footprint(94, 68) + box(94, 68, 64) + front(94, 64, many(3, j => many(8, i => rect(5 + i * 11, 5 + j * 17, 7, 12, side, 0, thin))) + path('M0 56h94')) +
    right(64, many(3, j => many(5, i => rect(5 + i * 12, 5 + j * 17, 8, 12, wash, 0, thin))) + rect(23, 36, 22, 28, shade) + path('M34 36v28')) +
    flat(94, 64, rect(5, 5, 84, 58, wash)) + at(-22, -87, box(28, 23, 11) + flat(28, 11, louvers(4, 3, 7, 17)));
}

function outcome(state: ActionState, size = 1) {
  const outline = 'stroke="var(--result)" stroke-width="2.6"';
  const pen = 'stroke="var(--result)" stroke-width="4"';
  const signs = {
    proceso: dot(0, 0, 23, paper, outline) +
      motion('wheel', path('M0-14A14 14 0 1 1-14 0', 'none', pen)),
    exito: dot(0, 0, 23, paper, outline) + path('M-11 0l8 8 15-17', 'none', pen),
    error: path('M-23 13 -4-20Q0-26 4-20L23 13Q27 21 18 21H-18Q-27 21-23 13Z', paper, outline) +
      path('M0-7V5', 'none', pen) + dot(0, 13, 2.3, 'var(--result)', 'stroke="none"'),
    cancelado: rect(-21, -21, 42, 42, paper, 9, outline) + rect(-9, -9, 18, 18, 'var(--result)', 2, 'stroke="none"')
  };
  return group('scale(' + size + ')', '<g class="bo-stamp">' + signs[state] + '</g>');
}

function assistant(state?: ActionState) {
  // El rostro ocupa el visor. Las señales de la operación van junto a la antena.
  const mint = '#a3f1dc';
  // Dos trazos espejados. Sólo cambia su curvatura o inclinación.
  const gaze = {
    reposo: 'M0-8V8',
    proceso: 'M-2-8L2 7',
    exito: 'M-9 3Q0-10 9 3',
    error: 'M-6 5L5-4',
    cancelado: 'M-7 1H7'
  };
  function eye(direction: number) {
    const stroke = path(gaze[state || 'reposo'], 'none', 'stroke="' + mint + '" stroke-width="6.5"');
    return at(direction * 27, 0, motion('gaze', motion('eyelids', group('scale(' + (-direction) + ' 1)', stroke))));
  }
  const face = eye(-1) + eye(1);
  const status = !state ? '' : state === 'proceso' ?
    at(89, -87, many(5, i => at((i - 2) * 6, 0, motion('spectrum', rect(-2.1, -14, 4.2, 28, accent, 2.1, 'stroke="none"'), -i * .19)))) :
    at(92, -82, outcome(state, 1.26));
  const antenna = ellipse(35, -54, 10, 4, side) + ellipse(35, -57, 8, 3.5, paper) +
    path('M35-57 46-93', 'none', 'stroke="var(--line)" stroke-width="4"') +
    path('M34-58 44-90', 'none', 'stroke="var(--paper)" stroke-width="1.2"') +
    dot(46, -94, 7, paper, bold) + dot(46, -94, 4, 'var(--result)', 'stroke="none"') +
    (state === 'proceso' ? motion('blink', dot(46, -94, 11, mint, 'stroke="none" opacity=".4"')) : '');
  const shell = path('M-107-32Q-101-60-68-68L-22-78Q2-83 30-74L85-55Q112-46 113-20L110 12Q109 30 89 43L42 69Q26 79 5 76L-67 62Q-80 60-89 45L-104 19Q-114-3-107-32Z', side) +
    path('M-105-35Q-97-62-68-68L-23-78Q2-83 30-74L85-55Q95-52 100-46L54-24 -90-22Z', paper) +
    path('M42 69 53 40 69 26 73-17Q73-28 63-36L100-46Q118-28 110 11Q109 30 89 43Z', wash) +
    path('M-109-20Q-108-56-77-58L35-45Q65-42 69-15L65 21Q65 31 57 40L39 65Q31 80 6 76L-66 62Q-82 59-91 40L-104 18Q-111 6-109-20Z', paper) +
    many(3, i => path('M81 ' + (-5 + i * 8) + 'l13-7', 'none', 'stroke-width="2"'));
  const visor = path('M-101-22Q-99-47-76-47L32-34Q59-31 58-9L55 18Q54 26 47 31L25 46Q19 50 5 47L-69 34Q-88 31-94 16Q-102 0-101-22Z', shade) +
    path('M-95-20Q-94-41-74-40L32-28Q52-25 51-9L48 15Q48 22 41 26L22 39Q16 43 5 40L-69 27Q-82 25-87 12Q-97-9-95-20Z', '#102e2c', 'stroke="#0e3531" stroke-width="2"') +
    path('M-86-21Q-84-33-73-32L-35-28', 'none', 'stroke="#628d82" stroke-width="1.2"') +
    group('matrix(1 .14 -.04 1 -22 0)', face);
  return at(238, 257, ellipse(0, 0, 75, 11, 'var(--shadow)', 'stroke="none"')) +
    at(239, 147, motion('hoverbot', shell + antenna + visor + status), 1.13);
}

function report(state: ActionState) {
  const done = state === 'exito', failed = state === 'error', stopped = state === 'cancelado';
  const h = stopped ? 38 : failed ? 82 : 112;
  const paperEdge = failed ? 'M0 0H55L61 10 70 1 73 14 84 0H136' : 'M0 0H136';
  const sheet = path(paperEdge + 'v' + h + 'H0Z', paper) +
    rect(10, 10, 44, 6, accent, 0, 'stroke="none"') +
    path('M10 24h68m6 0h8', 'none', thin) +
    (stopped ? '' : rect(10, 34, 116, h - 43, wash, 2, thin) +
      many(6, i => {
        const height = [12, 24, 17, 36, 28, 46][i] * (failed ? .5 : 1);
        return at(19 + i * 17, h - 16, motion('printing', rect(0, -height, 10, height, i === 5 ? accent : side, 1, thin), -i * .24));
      }) + path('M16 ' + (h - 16) + 'h101', 'none', thin));
  const printer = footprint(160, 88) + box(160, 88, 64) +
    right(64, rect(6, 6, 76, 51, 'none', 2, thin) + louvers(16, 14, 19, 35)) +
    flat(160, 64, rect(7, 17, 146, 20, shade, 2) + rect(9, 22, 142, 8, '#173d37', 1) + louvers(16, 52, 13, 18)) +
    front(160, 64, rect(7, 8, 146, 26, wash, 4) + rect(15, 15, 78, 11, shade, 2) +
      dot(137, 21, 5, 'var(--result)') + dot(120, 21, 3, ink) + rect(15, 43, 130, 10, '#123a34', 2)) +
    at(-13, -9, box(132, 39, 4) + flat(132, 4, rect(7, 4, 118, 30, wash, 1) +
      (done ? path('M16 10h80m-80 6h87m-87 6h61') : ''))) +
    at(-123, -138, group('matrix(1 .5 0 1 0 0)', at(0, -h, sheet)));
  return at(262, 274, printer) + at(382, 218, folder(), .68) + at(75, 226, grove, .76) +
    at(311, 97 + (112 - h) * .68, outcome(state, 1.14));
}

function digest(state: ActionState) {
  const lift = state === "cancelado" ? 66 : state === "error" ? 34 : 0;
  return wire('M91 173 91 206 233 277 299 244 240 215', 4.2, -1.2) +
    wire('M388 144 424 162 276 236', 3.2, -1.7) +
    wire('M367 232 300 266 243 237', 2.8) + node(91, 206) + node(233, 277) +
    at(111, 181, database(), .84) + at(387, 153, rack(4), .76) +
    at(240, 253, box(92, 88, 12) + at(0, -12, box(92, 88, 5)) +
      flat(92, 17, rect(6, 5, 80, 78, side, 2)) +
      at(-3, -24, box(69, 47, 12, shade, side, wash)) +
      at(-4, -34, right(129 - lift, rect(0, 0, 90, 128 - lift, side, 3))) +
      at(-14, -29, right(126 - lift, motion('feed', page(91, 126 - lift, true) + (lift ? '' : path('M10 52h68M10 60h45M10 68h32', 'none', thin))))) +
      at(-24, -13, box(18, 110, 17, side, wash, side) + right(17, lamp(12, 8) + path('M24 8h74', 'none', thin)))) +
    at(388, 243, folder(), .8) + at(116, 248, grove, .7) + at(240, 73 + lift, outcome(state));
}

function diagnosis(state: ActionState) {
  const plane = path('M-122 -24 0-85 122-24 0 37Z', signal, 'fill-opacity=".14" stroke="var(--signal)" stroke-width="2"') +
    path('M-122-24 0 37 122-24', 'none', 'stroke="var(--signal)" stroke-width="3"') +
    dot(-122, -24, 4, signal) + dot(122, -24, 4, signal);
  return wire('M117 167 87 182 238 258 378 188 355 176', 3.8) + node(238, 258) +
    at(360, 185, rack(4), .78) + at(117, 194, rack(3), .78) +
    at(237, 250, rack(7) + (state === 'proceso' ? motion('scan', plane) : state === 'error' ? at(0, -52, plane) : ''), 1.18) +
    at(389, 251, terminal(true, state === 'exito'), .74) + at(74, 250, grove, .73) +
    at(290, 62, outcome(state, 1.1));
}

function support(state: ActionState) {
  const slip = front(54, 34, rect(0, 0, 54, 34, paper, 3) + path('M8 10h27M8 17h37M8 24h18') + lamp(45, 10));
  const [x, y] = { proceso: [228, 80], exito: [373, 43], error: [237, 114], cancelado: [146, 181] }[state];
  return at(89, 126, grove, .85) + at(392, 113, tree) +
    at(342, 190, building(), 1.13) + at(406, 183, tree, .92) +
    at(154, 226, terminal(false, state === 'exito'), 1.23) +
    wire('M133 228 218 270 381 189 340 169', 4.6, -1.6) + node(133, 228) + node(381, 189) +
    (state === 'proceso' ? at(213, 165, motion('ticket', slip)) : state === 'exito' ? '' : state === 'error' ? at(241, 177, slip) : at(139, 233, slip)) +
    at(x, y, outcome(state)) + at(307, 267, grove, .72);
}

function search(state: ActionState) {
  const lens = path('M33 32l63 62', 'none', 'stroke="var(--line)" stroke-width="17"') +
    path('M34 32l61 61', 'none', 'stroke="var(--wash)" stroke-width="13"') +
    path('M48 45l48 48', 'none', 'stroke="var(--accent)" stroke-width="14"') +
    dot(0, 0, 50, side, bold) + dot(0, 0, 44, paper) + dot(0, 0, 39, wash) +
    path('M-25-1 0-13 25-1 0 13Z', 'none', bold) + node(-25, -1) + node(0, -13) + node(25, -1) + node(0, 13) +
    path('M-26-17Q-18-30-5-31', 'none', 'stroke="var(--paper)" stroke-width="4"');
  return wire('M100 182 100 212 231 277 383 201', 5.2, -2.4) + node(231, 277) +
    at(112, 199, building(), .88) + at(242, 150, building(), .98) + at(376, 190, building(), .75) +
    at(126, 240, grove, .68) + at(388, 219, tree, .85) + (state === 'proceso' ? at(245, 153, motion('look', lens)) : at(state === 'cancelado' ? 314 : 222, state === 'cancelado' ? 165 : 119, lens)) +
    at(state === 'cancelado' ? 349 : 274, state === 'cancelado' ? 133 : 66, outcome(state));
}

const drawings = { report, digest, diagnosis, support, search };

export function drawScene(scene: Scene, state?: ActionState) {
  if (scene === 'fibot') return assistant(state);
  return state ? grid() + drawings[scene](state) : '';
}
