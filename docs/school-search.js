// 이룸은행 학교 검색 (학생 회원가입·교사 학교 관리에서 함께 사용)
//  · 전국 학교 목록: assets/schools-e.json(초) / -m(중) / -h(고)  ([학교명, 주소] 배열)
//    공공데이터포털 '전국초중등학교위치표준데이터'로 만들어요 (tools/build_schools.py)
//  · 글자를 하나 쓸 때마다 바로 검색 (검색 버튼 필요 없음)
//    - 자음만 쓰면(ㅎ, ㅎㄱ) → 초성이 그렇게 시작하는 학교
//    - 글자를 쓰면(한가람) → 이름에 그 글자가 들어간 학교
//    - 쓰는 중인 마지막 글자(한가ㄹ, 한가라)도 맞춰 줌
(function () {
  const CHO = 'ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ';
  const isSyl = c => c >= '가' && c <= '힣';
  const isCho = c => CHO.includes(c);
  const parts = c => { const n = c.charCodeAt(0) - 0xAC00; return { cho: Math.floor(n / 588), jung: Math.floor(n % 588 / 28), jong: n % 28 }; };
  const choOf = c => isSyl(c) ? CHO[parts(c).cho] : c;
  // 받침 → 다음 글자 첫소리로 넘어갈 수 있는 경우 (예: '항' 입력 중 → '하ㄱ'…)
  const JONG2CHO = { 1: 'ㄱ', 4: 'ㄴ', 7: 'ㄷ', 8: 'ㄹ', 16: 'ㅁ', 17: 'ㅂ', 19: 'ㅅ', 21: 'ㅇ', 22: 'ㅈ', 23: 'ㅊ', 24: 'ㅋ', 25: 'ㅌ', 26: 'ㅍ', 27: 'ㅎ' };

  // 이름의 i번째부터 query가 맞는지 (마지막 글자는 쓰는 중일 수 있음)
  function matchAt(name, i, q) {
    for (let k = 0; k < q.length; k++) {
      const qc = q[k], nc = name[i + k];
      if (nc === undefined) return false;
      const last = k === q.length - 1;
      if (qc === nc) continue;
      if (isCho(qc)) { if (choOf(nc) === qc) continue; return false; }
      if (isSyl(qc) && isSyl(nc) && last) {
        const a = parts(qc), b = parts(nc);
        if (a.cho === b.cho && a.jung === b.jung) {
          if (a.jong === 0) continue;                          // '하' → 한/항/할…
          const nx = name[i + k + 1];                          // '항' → '하' + 다음 글자 'ㄱ…'
          if (b.jong === 0 && nx && choOf(nx) === JONG2CHO[a.jong]) continue;
        }
      }
      return false;
    }
    return true;
  }
  function score(name, q) {
    // '○○초등학교'의 '학교' 부분까지 맞추면 '하'만 써도 모든 학교가 나오므로, 학교급 글자는 빼고 비교
    const n = name.replace(/\s/g, '').replace(/(초등|중|고등)?학교$/, '') || name;
    if (!q) return -1;
    if ([...q].every(isCho)) {                                  // 자음만: 초성이 그렇게 시작
      if (matchAt(n, 0, q)) return 0;
      return -1;
    }
    for (let i = 0; i + q.length <= n.length; i++) if (matchAt(n, i, q)) return i === 0 ? 1 : 2 + i;
    return -1;
  }

  const cache = {};
  const LEVEL_SUFFIX = { '초': '초등학교', '중': '중학교', '고': '고등학교' };
  async function load(level, base) {
    if (cache[level]) return cache[level];
    try {
      const r = await fetch(`${base}assets/schools-${{ "초": "e", "중": "m", "고": "h" }[level]}.json`, { cache: 'force-cache' });
      cache[level] = r.ok ? await r.json() : [];
    } catch (e) { cache[level] = []; }
    return cache[level];
  }
  // extra: 선생님이 등록한 학교 [{name,address}] - 학교급은 이름으로 판단
  async function search(level, query, extra, base, limit) {
    const q = String(query || '').replace(/\s/g, '');
    if (!q) return { items: [], total: 0 };
    const list = (await load(level, base || '')).map(x => ({ name: x[0], address: x[1] }));
    const suf = LEVEL_SUFFIX[level];
    const seen = new Set(list.map(x => x.name + '|' + x.address));
    (extra || []).forEach(x => {
      const lv = /초등학교$/.test(x.name) ? '초' : /중학교$/.test(x.name) ? '중' : /고등학교$/.test(x.name) ? '고' : null;
      if ((lv === null || lv === level) && !seen.has(x.name + '|' + x.address)) list.push({ name: x.name, address: x.address || '' });
    });
    const hits = [];
    for (const x of list) { const s = score(x.name, q); if (s >= 0) hits.push([s, x]); }
    hits.sort((a, b) => a[0] - b[0] || a[1].name.localeCompare(b[1].name, 'ko'));
    return { items: hits.slice(0, limit || 80).map(h => h[1]), total: hits.length, suffix: suf };
  }
  window.SchoolSearch = { search, load, score };
})();
