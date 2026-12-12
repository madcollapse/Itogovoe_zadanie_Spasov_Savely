import json
import requests
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import time
import logging
import argparse
import os

# --- НАСТРОЙКА ЛОГИРОВАНИЯ (Блок Б) ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("app.log", encoding='utf-8'), logging.StreamHandler()]
)

# --- ЗАГРУЗКА КОНФИГА (Блок Б) ---
def load_config(config_path="config.json"):
    if not os.path.exists(config_path):
        logging.warning(f"Файл {config_path} не найден. Используются настройки по умолчанию.")
        return {
            "log_file": "suricata_logs.json", "cvss_threshold": 7.0,
            "report_file": "report.json", "chart_vuln": "vulnerability_chart.png",
            "chart_risk": "risk_distribution_chart.png"
        }
    with open(config_path, 'r', encoding='utf-8') as f:
        return json.load(f)

# --- ЭТАП 1: СБОР ДАННЫХ ---
def load_logs(file_path):
    logging.info(f"Загрузка логов из {file_path}...")
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        logging.error(f"Файл {file_path} не найден.")
        return []
    except json.JSONDecodeError:
        logging.error("Ошибка парсинга JSON в логах.")
        return []

def check_ip_api(ip):
    try:
        time.sleep(0.2)
        response = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,isp,query", timeout=5)
        if response.status_code == 429:
            logging.warning(f"Лимит запросов API (429) для {ip}.")
            return {"status": "fail"}
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        logging.error(f"Ошибка API для {ip}: {e}")
        return {"status": "fail", "country": "Unknown"}

def get_vulnerabilities():
    logging.info("Запрос к API уязвимостей (имитация)...")
    return [
        {"cve_id": "CVE-2023-1234", "cvss_score": 9.8, "description": "Critical RCE"},
        {"cve_id": "CVE-2023-5678", "cvss_score": 7.5, "description": "High SQLi"},
        {"cve_id": "CVE-2023-9999", "cvss_score": 4.0, "description": "Low XSS"}
    ]

# --- ЭТАП 2: АНАЛИЗ И РИСК (Блок А) ---
def calculate_risk_score(cvss=0, dns_count=0, ip_threat_level=0):
    norm_cvss = cvss / 10.0
    norm_dns = min(dns_count / 5.0, 1.0)
    score = (norm_cvss * 0.5) + (norm_dns * 0.3) + (ip_threat_level * 0.2)
    return round(score * 10, 1)

def get_risk_level(score):
    if score >= 8.0: return "Critical"
    elif score >= 6.0: return "High"
    elif score >= 3.0: return "Medium"
    else: return "Low"

def analyze_data(logs, vulns, config):
    logging.info("Анализ данных...")
    threats = []
    df_logs = pd.DataFrame(logs)
    
    if not df_logs.empty:
        dns_counts = df_logs.groupby(['src_ip', 'dns_query']).size().reset_index(name='count')
        suspicious_dns = dns_counts[dns_counts['count'] > 1]
        
        for _, row in suspicious_dns.iterrows():
            ip_threat = 1 if row['src_ip'] == "185.220.101.5" else 0 
            score = calculate_risk_score(dns_count=row['count'], ip_threat_level=ip_threat)
            threats.append({
                "type": "Suspicious DNS", "ip": row['src_ip'],
                "detail": f"DNS {row['dns_query']} ({row['count']} раз)",
                "risk_score": score, "risk_level": get_risk_level(score)
            })

    for v in vulns:
        score = calculate_risk_score(cvss=v['cvss_score'])
        threats.append({
            "type": "Vulnerability", "ip": "N/A",
            "detail": f"{v['cve_id']} (CVSS: {v['cvss_score']})",
            "risk_score": score, "risk_level": get_risk_level(score)
        })
    return threats

# --- ЭТАП 3: РЕАГИРОВАНИЕ (Блок А) ---
def respond_to_threats(threats):
    logging.info("--- РЕАГИРОВАНИЕ ---")
    for t in threats:
        level = t['risk_level']
        if level == "Critical":
            logging.critical(f"[БЛОКИРОВКА] {t['type']} | {t['detail']} | IP: {t['ip']}")
        elif level == "High":
            logging.warning(f"[УВЕДОМЛЕНИЕ] {t['type']} | {t['detail']}")
        else:
            logging.info(f"[ЖУРНАЛ] {t['type']} | {t['detail']}")

# --- ЭТАП 4: ОТЧЕТ И ГРАФИКИ ---
def generate_report(threats, vulns, config):
    logging.info("Формирование отчета...")
    with open(config.get('report_file', 'report.json'), 'w', encoding='utf-8') as f:
        json.dump({"threats": threats, "vulnerabilities": vulns}, f, indent=4, ensure_ascii=False)

    df_threats = pd.DataFrame(threats)
    if not df_threats.empty:
        plt.figure(figsize=(8, 5))
        sns.countplot(data=df_threats, x='risk_level', order=['Critical', 'High', 'Medium', 'Low'], palette='Reds_r')
        plt.title('Распределение угроз по уровням риска')
        plt.tight_layout()
        plt.savefig(config.get('chart_risk', 'risk_distribution_chart.png'))
        plt.close()

    if vulns:
        df_vulns = pd.DataFrame(vulns)
        plt.figure(figsize=(8, 5))
        sns.barplot(x='cve_id', y='cvss_score', data=df_vulns, palette='Reds_r')
        plt.axhline(y=config.get('cvss_threshold', 7.0), color='r', linestyle='--')
        plt.title('Уровень опасности уязвимостей (CVSS)')
        plt.tight_layout()
        plt.savefig(config.get('chart_vuln', 'vulnerability_chart.png'))
        plt.close()
    logging.info("Отчеты и графики сохранены.")

# --- ГЛАВНАЯ ФУНКЦИЯ (Блок Б) ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Мониторинг угроз")
    parser.add_argument("--log", help="Путь к файлу логов")
    parser.add_argument("--config", default="config.json", help="Путь к конфигу")
    parser.add_argument("--cvss", type=float, help="Порог CVSS")
    args = parser.parse_args()

    config = load_config(args.config)
    if args.log: config['log_file'] = args.log
    if args.cvss: config['cvss_threshold'] = args.cvss

    logs = load_logs(config.get('log_file', 'suricata_logs.json'))
    vulns = get_vulnerabilities()
    
    vulns = [v for v in vulns if v['cvss_score'] >= config.get('cvss_threshold', 7.0)]

    found_threats = analyze_data(logs, vulns, config)
    respond_to_threats(found_threats)
    generate_report(found_threats, vulns, config)
    
    logging.info("Работа скрипта завершена.")