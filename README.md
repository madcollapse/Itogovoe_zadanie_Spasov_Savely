# Автоматизированный мониторинг и реагирование на угрозы

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Pandas](https://img.shields.io/badge/Pandas-2.0%2B-darkblue)
![Matplotlib](https://img.shields.io/badge/Matplotlib-3.7%2B-blue)
![Seaborn](https://img.shields.io/badge/Seaborn-0.12%2B-blue)
![Requests](https://img.shields.io/badge/Requests-2.31%2B-blue)

## Описание проекта
Данный проект представляет собой инструмент на Python для автоматизированного сбора, анализа и реагирования на угрозы информационной безопасности. Скрипт получает данные из логов Suricata и публичного API (ip-api.com). В проекте реализована логика корреляции данных, оценка уровня риска и генерация отчетов с визуализацией.

Создан в рамках **ИТОГОВОГО ЗАДАНИЯ** по курсу Python.

## Ключевые возможности:
- Сбор данных из двух источников: логи Suricata (`suricata_logs.json`) и API (`ip-api.com`).
- Анализ уязвимостей с фильтрацией по CVSS (порог 7.0).
- Определение подозрительных IP по аномальной DNS-активности.
- Имитация блокировки IP-адресов и вывод уведомлений в консоль.
- Формирование отчетов в формате JSON и построение графиков (PNG).
- Расчет уровня риска (Risk Score) для каждой угрозы.

## Структура репозитория
```text
threat-monitor/
├── main.py                 # Точка входа, весь основной код (База + Блок А + Блок Б)
├── test_main.py            # Автотесты (pytest)
├── config.json             # Файл конфигурации
├── config.json.example     # Пример конфигурации для GitHub
├── suricata_logs.json      # Пример логов Suricata
├── requirements.txt        # Зависимости проекта
├── README.md               # Документация
├── app.log                 # Лог-файл (создается при запуске)
├── report.json             # Отчет (создается при запуске)
├── vulnerability_chart.png # График CVSS (создается при запуске)
└── risk_distribution_chart.png # График рисков (создается при запуске)