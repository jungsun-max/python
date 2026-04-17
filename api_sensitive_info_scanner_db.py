#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
API 민감정보 전수조사 - 실제 DB 연결 버전 (MS SQL)
"""

import pyodbc
import re
from datetime import datetime
from html import escape
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict
import sys
import os


# ============================================================================
# 1. DB 연결 설정
# ============================================================================

def get_db_connection():
    """
    SQL Server 에 연결
    환경 변수에서 연결 정보 읽기
    """
    try:
        conn_str = os.getenv(
            "MSSQL_CONNECTION_STRING",
            "DRIVER={ODBC Driver 17 for SQL Server};SERVER=midb-az01-dev-link-01.5da5dea9bed3.database.windows.net;DATABASE=sdpsupport;UID=your_username;PWD=your_password"
        )
        
        conn = pyodbc.connect(conn_str)
        print(f"✓ DB 연결 성공: sdpsupport")
        return conn
    except Exception as e:
        print(f"✗ DB 연결 실패: {e}")
        sys.exit(1)


# ============================================================================
# 2. 민감정보 분류 정의 (내부 규정)
# ============================================================================

SENSITIVE_CATEGORIES = {
    "GRADE_1": {  # 1 등급: 단말정보
        "imsi": {
            "ko": "이동가입자 식별번호 (IMSI)",
            "keywords": ["imsi", "이동가입자", "가입자식별"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "imei": {
            "ko": "단말기 고유 식별번호 (IMEI)",
            "keywords": ["imei", "단말기고유", "단말기식별"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "iccid": {
            "ko": "USIM 카드 고유 식별번호 (ICCID)",
            "keywords": ["iccid", "usim", "usim 카드", "usim 고유"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "eid": {
            "ko": "eSIM 고유 식별자 (EID)",
            "keywords": ["eid", "esim", "esim 고유", "eSIM 식별자"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "ki": {
            "ko": "가입자 인증 비밀키 (Ki)",
            "keywords": ["ki", "인증비밀키", "가입자인증키"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "opc": {
            "ko": "인증 알고리즘 비밀 파라미터 (Opc)",
            "keywords": ["opc", "인증알고리즘", "비밀파라미터"],
            "risk": "1 등급 (단말정보)",
            "require_masking": True,
            "encryption_required": True
        }
    },
    "GRADE_2": {  # 2 등급: 개인식별정보
        "password": {
            "ko": "비밀번호",
            "keywords": ["password", "pwd", "비밀번호", "passwd", "pw", "secret", "인증정보"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "biometric": {
            "ko": "생체인식번호",
            "keywords": ["biometric", "생체인식", "지문", "홍채", "안면"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "resident_number": {
            "ko": "주민등록번호",
            "keywords": ["resident", "rrn", "ssn", "주민", "등록번호", "주민번호", "social_security"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "passport": {
            "ko": "여권번호",
            "keywords": ["passport", "여권", "여권번호", "passport_no"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "drivers_license": {
            "ko": "운전면허번호",
            "keywords": ["drivers_license", "운전면허", "면허번호", "license"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "alien_registration": {
            "ko": "외국인등록번호",
            "keywords": ["alien", "외국인", "외국인등록", "foreigner"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "overseas_korean": {
            "ko": "국내거소신고번호",
            "keywords": ["overseas_korean", "거소신고", "재외동포"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "bank_account": {
            "ko": "계좌번호",
            "keywords": ["account", "bank", "계좌", "은행", "acc", "deposit", "금융거래"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "credit_card": {
            "ko": "신용카드번호",
            "keywords": ["card", "credit", "카드", "신용카드", "payment", "결재", "card_no"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": True
        },
        "location": {
            "ko": "위치정보",
            "keywords": ["location", "gps", "위치", "기지국", "지리적"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "name": {
            "ko": "이름",
            "keywords": ["name", "이름", "성명", "fullname", "full_name", "실명"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "birth_date": {
            "ko": "생년월일",
            "keywords": ["birth", "birthday", "생년월일", "birthdate", "dob", "생일", "출생일자"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "gender": {
            "ko": "성별",
            "keywords": ["gender", "sex", "성별", "male", "female"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "phone_number": {
            "ko": "휴대전화번호",
            "keywords": ["phone", "mobile", "휴대폰", "핸드폰", "전화번호", "cell", "tel", "휴대전화"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "email": {
            "ko": "이메일",
            "keywords": ["email", "mail", "이메일", "@", "address"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        },
        "address": {
            "ko": "상세주소",
            "keywords": ["address", "addr", "주소", "상세주소", "거주지"],
            "risk": "2 등급 (개인식별정보)",
            "require_masking": True,
            "encryption_required": False
        }
    }
}


# ============================================================================
# 3. 데이터 클래스 정의
# ============================================================================

@dataclass
class SensitiveParam:
    """민감 파라미터 정보"""
    api_no: str
    api_nm: str
    system_id: str
    system_nm: str
    param_no: str
    param_nm: str
    param_type: str
    param_desc: str
    category: str
    category_ko: str
    risk_level: str
    require_masking: bool
    encryption_required: bool
    matched_keyword: str


@dataclass
class SystemSummary:
    """시스템별 요약"""
    system_id: str
    system_nm: str
    total_apis: int
    sensitive_apis: int
    total_params: int
    sensitive_params: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int


# ============================================================================
# 4. 민감정보 매칭 로직
# ============================================================================

def match_sensitive_info(param_name: str, param_desc: str) -> Tuple[str, str, str, bool]:
    """
    파라미터에서 민감정보 매칭
    
    Args:
        param_name: 파라미터명
        param_desc: 파라미터 설명
    
    Returns:
        (category_key, category_ko, matched_keyword, encryption_required) or (None, None, None, False)
    """
    text = f"{param_name} {param_desc}".lower()
    
    for risk_level, categories in SENSITIVE_CATEGORIES.items():
        for cat_key, cat_info in categories.items():
            for keyword in cat_info["keywords"]:
                if keyword.lower() in text:
                    encryption_required = cat_info.get("encryption_required", False)
                    return (cat_key, cat_info["ko"], keyword, encryption_required)
    
    return (None, None, None, False)


# ============================================================================
# 5. DB 에서 데이터 추출
# ============================================================================

def extract_api_data(conn):
    """
    DB 에서 API 파라미터 데이터 추출
    
    쿼리:
    - KOA_TB_API_DEF: API 정의
    - KOA_TB_API_PARAM: 파라미터 정보
    - KOA_TB_API_SPC: YAML 스펙
    - KOA_TB_API_SYSTEM: 시스템 정보
    """
    
    query = """
    SELECT 
        A.API_NO,
        A.API_NM,
        A.BSTGW_TB_SYS_ID as SYS_ID,
        D.SYS_NM,
        B.PARAM_NO,
        B.PARAM_NM,
        B.PARAM_TYPE_CD as PARAM_TYPE,
        B.PARAM_DESC,
        B.REQUIRED,
        C.YAML_FILE_PATH,
        C.YAML_SBST
    FROM KOA_TB_API_DEF A WITH(NOLOCK)
    INNER JOIN KOA_TB_API_PARAM B WITH(NOLOCK) ON A.API_NO = B.API_NO
    INNER JOIN KOA_TB_API_SPC C WITH(NOLOCK) ON A.API_SPC_NO = C.API_SPC_NO
    LEFT JOIN KOA_TB_API_SYSTEM D WITH(NOLOCK) ON A.BSTGW_TB_SYS_ID = D.SYS_ID
    WHERE A.USE_YN = 'Y'
      AND B.HIDDEN = 'N'
    ORDER BY A.BSTGW_TB_SYS_ID, A.API_NO
    """
    
    cursor = conn.cursor()
    
    try:
        print(f"  → 쿼리 실행 중...")
        cursor.execute(query)
        rows = cursor.fetchall()
        
        print(f"  → {len(rows)}개 레코드 추출 완료")
        return rows
    except Exception as e:
        print(f"✗ 쿼리 실행 실패: {e}")
        sys.exit(1)


# ============================================================================
# 6. YAML 파싱 (중복 파라미터 제거)
# ============================================================================

def parse_yaml_params(yaml_content: str) -> List[Dict[str, Any]]:
    """
    YAML 본문에서 파라미터 추출 (간단한 패턴 매칭)
    """
    import yaml
    
    try:
        data = yaml.safe_load(yaml_content)
        params = []
        
        # YAML 구조에 따라 파라미터 추출
        if isinstance(data, dict):
            paths = data.get('paths', {})
            for path, methods in paths.items():
                for method, details in methods.items():
                    if 'parameters' in details:
                        for param in details['parameters']:
                            params.append({
                                'param_nm': param.get('name', ''),
                                'param_type': param.get('in', 'unknown'),
                                'param_desc': param.get('description', '')
                            })
        
        return params
    except Exception as e:
        print(f"  ⚠ YAML 파싱 실패: {e}")
        return []


def extract_unique_params_from_yaml(yaml_content: str, api_nm: str) -> List[Dict[str, Any]]:
    """
    YAML 에서 고유 파라미터만 추출 (중복 제거)
    """
    params = parse_yaml_params(yaml_content)
    
    # 중복 제거 (param_nm + param_type 조합)
    seen = set()
    unique_params = []
    
    for param in params:
        key = f"{param['param_nm']}_{param['param_type']}"
        if key not in seen:
            seen.add(key)
            unique_params.append(param)
    
    return unique_params


# ============================================================================
# 7. HTML 리포트 생성
# ============================================================================

def generate_html_report(
    sensitive_params: List[SensitiveParam],
    system_summaries: List[SystemSummary],
    output_path: str = "sensitive_info_report.html"
):
    """
    HTML 리포트 생성 (등급별 분류)
    """
    
    # 통계 계산 (등급별)
    total_params = len(sensitive_params)
    grade1_count = sum(1 for p in sensitive_params if "1 등급" in p.risk_level)
    grade2_count = sum(1 for p in sensitive_params if "2 등급" in p.risk_level)
    
    # 카테고리별 집계
    category_counts = defaultdict(int)
    for param in sensitive_params:
        category_counts[param.category_ko] += 1
    
    html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>API 민감정보 전수조사 리포트</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Malgun Gothic', Arial, sans-serif; background: #f5f5f5; padding: 20px; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ color: #333; margin-bottom: 20px; padding-bottom: 10px; border-bottom: 3px solid #007bff; }}
        h2 {{ color: #555; margin: 30px 0 15px; padding: 10px; background: #e9ecef; border-left: 4px solid #007bff; }}
        
        .summary-cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .card {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .card h3 {{ font-size: 14px; color: #666; margin-bottom: 10px; }}
        .card .value {{ font-size: 28px; font-weight: bold; color: #333; }}
        .card.grade1 .value {{ color: #dc3545; }}
        .card.grade2 .value {{ color: #fd7e14; }}
        
        .system-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .system-card {{ background: white; padding: 15px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .system-card h3 {{ color: #007bff; margin-bottom: 10px; }}
        .system-card .stat {{ display: flex; justify-content: space-between; padding: 5px 0; border-bottom: 1px solid #eee; }}
        
        table {{ width: 100%; border-collapse: collapse; background: white; margin-bottom: 30px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #007bff; color: white; font-weight: 600; }}
        tr:hover {{ background: #f8f9fa; }}
        
        .grade1-row {{ background: #f8d7da; color: #721c24; }}
        .grade2-row {{ background: #fff3cd; color: #856404; }}
        
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
        .badge-grade1 {{ background: #dc3545; color: white; }}
        .badge-grade2 {{ background: #fd7e14; color: white; }}
        
        .filter-section {{ margin-bottom: 20px; }}
        .filter-section label {{ margin-right: 10px; }}
        .filter-section select {{ padding: 8px; border: 1px solid #ddd; border-radius: 4px; }}
        
        .timestamp {{ color: #666; font-size: 12px; margin-top: 20px; }}
        
        @media print {{
            body {{ background: white; }}
            .container {{ max-width: 100%; }}
            .summary-cards, .system-grid {{ page-break-inside: avoid; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 API 민감정보 전수조사 리포트</h1>
        <p class="timestamp">생성일: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        
        <h2>📊 전체 요약</h2>
        <div class="summary-cards">
            <div class="card">
                <h3>총 민감 파라미터</h3>
                <div class="value">{total_params}</div>
            </div>
            <div class="card grade1">
                <h3>1 등급 (단말정보)</h3>
                <div class="value">{grade1_count}</div>
            </div>
            <div class="card grade2">
                <h3>2 등급 (개인식별정보)</h3>
                <div class="value">{grade2_count}</div>
            </div>
        </div>
        
        <h2>📋 카테고리별 분류</h2>
        <table>
            <thead>
                <tr>
                    <th>분류</th>
                    <th>개수</th>
                    <th>비율</th>
                </tr>
            </thead>
            <tbody>
"""
    
    for cat_ko, count in sorted(category_counts.items(), key=lambda x: -x[1]):
        ratio = (count / total_params * 100) if total_params > 0 else 0
        html += f"""                <tr>
                    <td>{escape(cat_ko)}</td>
                    <td>{count}</td>
                    <td>{ratio:.1f}%</td>
                </tr>
"""
    
    html += """            </tbody>
        </table>
        
        <h2>🏢 시스템별 현황</h2>
        <div class="system-grid">
"""
    
    for summary in system_summaries:
        html += f"""            <div class="system-card">
                <h3>{escape(summary.system_nm)} ({escape(summary.system_id)})</h3>
                <div class="stat"><span>총 API:</span> <strong>{summary.total_apis}</strong></div>
                <div class="stat"><span>민감 API:</span> <strong>{summary.sensitive_apis}</strong></div>
                <div class="stat"><span>총 파라미터:</span> <strong>{summary.total_params}</strong></div>
                <div class="stat"><span>민감 파라미터:</span> <strong>{summary.sensitive_params}</strong></div>
                <div class="stat"><span>1 등급:</span> <span class="badge badge-grade1">{summary.high_risk_count}</span></div>
                <div class="stat"><span>2 등급:</span> <span class="badge badge-grade2">{summary.medium_risk_count}</span></div>
            </div>
"""
    
    html += """        </div>
        
        <h2>🔍 민감 파라미터 상세 목록</h2>
        <div class="filter-section">
            <label>등급 필터:</label>
            <select id="gradeFilter" onchange="filterTable()">
                <option value="all">전체</option>
                <option value="1 등급">1 등급 (단말정보)</option>
                <option value="2 등급">2 등급 (개인식별정보)</option>
            </select>
        </div>
        
        <table id="sensitiveTable">
            <thead>
                <tr>
                    <th>API No</th>
                    <th>API 명</th>
                    <th>시스템</th>
                    <th>파라미터명</th>
                    <th>위치</th>
                    <th>설명</th>
                    <th>분류</th>
                    <th>등급</th>
                    <th>마스킹 필요</th>
                    <th>암호화 필요</th>
                    <th>매칭 키워드</th>
                </tr>
            </thead>
            <tbody>
"""
    
    for param in sensitive_params:
        if "1 등급" in param.risk_level:
            row_class = "grade1-row"
            badge_class = "badge-grade1"
        else:
            row_class = "grade2-row"
            badge_class = "badge-grade2"
        
        masking = "✓" if param.require_masking else "✗"
        encryption = "✓" if param.encryption_required else "✗"
        
        html += f"""                <tr class="{row_class}">
                    <td>{escape(param.api_no)}</td>
                    <td>{escape(param.api_nm)}</td>
                    <td>{escape(param.system_nm)}</td>
                    <td><code>{escape(param.param_nm)}</code></td>
                    <td>{escape(param.param_type)}</td>
                    <td>{escape(param.param_desc)}</td>
                    <td>{escape(param.category_ko)}</td>
                    <td><span class="badge {badge_class}">{param.risk_level}</span></td>
                    <td>{masking}</td>
                    <td>{encryption}</td>
                    <td>{escape(param.matched_keyword)}</td>
                </tr>
"""
    
    html += """            </tbody>
        </table>
        
        <h2>💡 조치 권고사항</h2>
        <div style="background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1);">
            <h3 style="color: #dc3545; margin-bottom: 15px;">1 등급 (단말정보) - 즉시 조치 필요</h3>
            <ul style="margin-left: 20px;">
                <li>IMSI, IMEI, ICCID, EID, Ki, Opc 등 <strong>필수 암호화</strong></li>
                <li>단말기 식별정보는 접근 제어 및 <strong>심층 로그 기록</strong></li>
                <li>전송 시 <strong>TLS 1.3 이상</strong> 필수</li>
            </ul>
            
            <h3 style="color: #fd7e14; margin: 15px 0 10px;">2 등급 (개인식별정보) - 우선 조치</h3>
            <ul style="margin-left: 20px;">
                <li>주민등록번호, 신용카드, 계좌번호는 <strong>강제 암호화</strong></li>
                <li>이름, 주소, 전화번호 등은 <strong>마스킹 처리</strong> 권장</li>
                <li>개인정보보호법 준수 및 <strong>이용자 동의</strong> 확인</li>
                <li>전송 시 <strong>HTTPS</strong> 필수</li>
            </ul>
        </div>
        
        <script>
            function filterTable() {
                const filter = document.getElementById('gradeFilter').value;
                const rows = document.querySelectorAll('#sensitiveTable tbody tr');
                
                rows.forEach(row => {
                    if (filter === 'all' || row.classList.contains('grade' + filter.replace(' ', '') + '-row')) {
                        row.style.display = '';
                    } else {
                        row.style.display = 'none';
                    }
                });
            }
        </script>
    </div>
</body>
</html>
"""
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    
    print(f"✓ HTML 리포트 생성 완료: {output_path}")


# ============================================================================
# 8. 메인 분석 로직
# ============================================================================

def analyze_sensitive_info(conn):
    """
    DB 에서 데이터를 추출하고 민감정보 분석
    """
    
    print("\n[1/4] DB 에서 API 데이터 추출 중...")
    rows = extract_api_data(conn)
    
    print("\n[2/4] 민감정보 매칭 중...")
    sensitive_params = []
    system_data = defaultdict(lambda: {
        "system_nm": "",
        "apis": set(),
        "total_params": 0,
        "sensitive_params": 0,
        "grade1": 0,
        "grade2": 0
    })
    
    # YAML 파싱 캐시 (동일 파일 재파싱 방지)
    yaml_cache = {}
    
    for row in rows:
        api_no = str(row.API_NO)
        api_nm = row.API_NM
        sys_id = row.SYS_ID or "unknown"
        sys_nm = row.SYS_NM or sys_id or "알 수 없음"
        param_nm = row.PARAM_NM
        param_type = row.PARAM_TYPE or "unknown"
        param_desc = row.PARAM_DESC or ""
        yaml_file_path = row.YAML_FILE_PATH or ""
        yaml_sbst = row.YAML_SBST or ""
        
        system_data[sys_id]["system_nm"] = sys_nm
        system_data[sys_id]["apis"].add(api_no)
        system_data[sys_id]["total_params"] += 1
        
        # 1. 파라미터명/설명에서 직접 매칭
        category, category_ko, matched_keyword, encryption_required = match_sensitive_info(param_nm, param_desc)
        
        # 2. YAML 본문에서도 매칭 시도 (추가 파라미터 발견)
        if not category and yaml_sbst:
            # YAML 캐싱
            if yaml_file_path not in yaml_cache:
                yaml_cache[yaml_file_path] = parse_yaml_params(yaml_sbst)
            
            for yaml_param in yaml_cache[yaml_file_path]:
                if yaml_param["param_nm"] == param_nm:
                    cat, cat_ko, kw, enc_req = match_sensitive_info(
                        yaml_param["param_nm"],
                        yaml_param.get("param_desc", "")
                    )
                    if cat:
                        category, category_ko, matched_keyword = cat, cat_ko, kw
                        break
        
        if category:
            # 등급 결정
            risk_level = None
            for risk_cat, cats in SENSITIVE_CATEGORIES.items():
                if category in cats:
                    risk_level = risk_cat
                    break
            
            if not risk_level:
                continue
            
            param_info = SensitiveParam(
                api_no=api_no,
                api_nm=api_nm,
                system_id=sys_id,
                system_nm=sys_nm,
                param_no=str(row.PARAM_NO),
                param_nm=param_nm,
                param_type=param_type,
                param_desc=param_desc,
                category=category,
                category_ko=category_ko,
                risk_level=risk_level,
                require_masking=SENSITIVE_CATEGORIES.get(risk_level, {}).get(category, {}).get("require_masking", False),
                encryption_required=SENSITIVE_CATEGORIES.get(risk_level, {}).get(category, {}).get("encryption_required", False),
                matched_keyword=matched_keyword
            )
            sensitive_params.append(param_info)
            system_data[sys_id]["sensitive_params"] += 1
            
            if "1 등급" in risk_level:
                system_data[sys_id]["grade1"] += 1
            elif "2 등급" in risk_level:
                system_data[sys_id]["grade2"] += 1
    
    print(f"  → {len(sensitive_params)}개 민감 파라미터 발견")
    
    # 3. 시스템 요약 생성
    print("\n[3/4] 시스템별 요약 생성 중...")
    system_summaries = []
    for sys_id, data in system_data.items():
        summary = SystemSummary(
            system_id=sys_id,
            system_nm=data["system_nm"],
            total_apis=len(data["apis"]),
            sensitive_apis=len(set(p.api_no for p in sensitive_params if p.system_id == sys_id)),
            total_params=data["total_params"],
            sensitive_params=data["sensitive_params"],
            high_risk_count=data["grade1"],  # 1 등급
            medium_risk_count=data["grade2"],  # 2 등급
            low_risk_count=0
        )
        system_summaries.append(summary)
    print(f"  → {len(system_summaries)}개 시스템 요약 완료")
    
    # 4. 리포트 생성
    print("\n[4/4] HTML 리포트 생성 중...")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_path = f"sensitive_info_report_{timestamp}.html"
    generate_html_report(sensitive_params, system_summaries, output_path)
    
    return sensitive_params, system_summaries


# ============================================================================
# 9. 콘솔 요약 출력
# ============================================================================

def print_console_summary(sensitive_params: List[SensitiveParam], system_summaries: List[SystemSummary]):
    """콘솔에 요약 출력"""
    
    print("\n" + "=" * 80)
    print("📊 API 민감정보 전수조사 결과")
    print("=" * 80)
    
    # 전체 통계
    total_grade1 = sum(s.high_risk_count for s in system_summaries)
    total_grade2 = sum(s.medium_risk_count for s in system_summaries)
    
    print(f"\n🔒 총 민감 파라미터: {len(sensitive_params)}개")
    print(f"   ├─ 1 등급 (단말정보): {total_grade1}개")
    print(f"   └─ 2 등급 (개인식별정보): {total_grade2}개")
    
    # 시스템별 상세
    print(f"\n🏢 시스템별 현황 ({len(system_summaries)}개 시스템):")
    print("-" * 80)
    
    for summary in sorted(system_summaries, key=lambda x: -x.high_risk_count):
        print(f"\n  {summary.system_nm} ({summary.system_id})")
        print(f"    ├─ 총 API: {summary.total_apis}개")
        print(f"    ├─ 민감 API: {summary.sensitive_apis}개")
        print(f"    ├─ 총 파라미터: {summary.total_params}개")
        print(f"    └─ 민감 파라미터: {summary.sensitive_params}개")
        print(f"        ├─ 1 등급 (단말정보): {summary.high_risk_count}개")
        print(f"        └─ 2 등급 (개인식별정보): {summary.medium_risk_count}개")
    
    # 상위 10 1 등급 API
    grade1_params = [p for p in sensitive_params if "1 등급" in p.risk_level]
    if grade1_params:
        print(f"\n⚠️  상위 10 1 등급 (단말정보) API:")
        print("-" * 80)
        for i, param in enumerate(grade1_params[:10], 1):
            print(f"  {i}. {param.api_no} - {param.api_nm}")
            print(f"     파라미터: {param.param_nm} ({param.category_ko})")
            print(f"     시스템: {param.system_nm}")
    
    print("\n" + "=" * 80)
    print("✓ 조사 완료!")
    print("=" * 80)


# ============================================================================
# 10. 메인 실행
# ============================================================================

def main():
    """메인 실행 함수"""
    
    print("=" * 80)
    print("API 민감정보 전수조사 - DB 연결 버전")
    print("=" * 80)
    
    # DB 연결
    print("\n[0/5] DB 연결 중...")
    conn = get_db_connection()
    
    try:
        # 분석 실행
        sensitive_params, system_summaries = analyze_sensitive_info(conn)
        
        # 콘솔 요약 출력
        print_console_summary(sensitive_params, system_summaries)
        
    finally:
        conn.close()
        print("\n✓ DB 연결 종료")


if __name__ == "__main__":
    main()
