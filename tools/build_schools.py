"""공공데이터포털 '전국초중등학교위치표준데이터' 파일(.xls/.xlsx/.csv)을
이룸은행 학교 검색용 목록(docs/assets/schools-e.json, -m, -h)으로 바꿉니다.

사용법:  python tools/build_schools.py <내려받은 파일>
"""
import json, sys, os
import pandas as pd

src = sys.argv[1]
ext = os.path.splitext(src)[1].lower()
if ext == '.csv':
    for enc in ('utf-8-sig', 'cp949', 'euc-kr'):
        try:
            df = pd.read_csv(src, encoding=enc, dtype=str); break
        except UnicodeDecodeError:
            continue
else:
    df = pd.read_excel(src, dtype=str)
df.columns = [str(c).strip() for c in df.columns]
# 제목 줄이 첫 줄이 아닌 경우(위에 빈 줄 등) '학교명'이 있는 줄을 찾아 제목으로 사용
if '학교명' not in df.columns:
    for i in range(min(10, len(df))):
        row = [str(v).strip() for v in df.iloc[i].tolist()]
        if '학교명' in row:
            df.columns = row
            df = df.iloc[i + 1:].reset_index(drop=True)
            break
need = ['학교명', '학교급구분']
for c in need:
    if c not in df.columns:
        sys.exit(f'열을 찾을 수 없어요: {c} (있는 열: {list(df.columns)})')
if '운영상태' in df.columns:
    df = df[df['운영상태'].fillna('').str.strip().isin(['운영', ''])]
road = df['소재지도로명주소'] if '소재지도로명주소' in df.columns else ''
lot = df['소재지지번주소'] if '소재지지번주소' in df.columns else ''
df = df.assign(addr=pd.Series(road).fillna('').str.strip().where(pd.Series(road).fillna('').str.strip() != '', pd.Series(lot).fillna('').str.strip()))
out_dir = os.path.join(os.path.dirname(__file__), '..', 'docs', 'assets')
total = 0
for key, lv in (('e', '초등학교'), ('m', '중학교'), ('h', '고등학교')):
    part = df[df['학교급구분'].fillna('').str.strip() == lv]
    rows = sorted({(n.strip(), a) for n, a in zip(part['학교명'].fillna(''), part['addr']) if n.strip()})
    with open(os.path.join(out_dir, f'schools-{key}.json'), 'w', encoding='utf-8') as f:
        json.dump([list(r) for r in rows], f, ensure_ascii=False, separators=(',', ':'))
    print(f'{lv}: {len(rows)}곳')
    total += len(rows)
print('합계', total)
