#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PROJECT ONE - EXECUTIVE AI CHIEF OFFICER
CEO-АГЕНТ для управления проектом
Версия 1.0 | 2025
"""

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
import sys

# ============================================================================
# КОНФИГУРАЦИЯ ПУТЕЙ И ПЕРЕМЕННЫХ
# ============================================================================

WORKSPACE_DIR = Path("workspace")
CONFIG_FILE = WORKSPACE_DIR / "config.json"
TASKS_FILE = WORKSPACE_DIR / "tasks.json"
DECISIONS_FILE = WORKSPACE_DIR / "decisions.json"
METRICS_FILE = WORKSPACE_DIR / "metrics" / "dashboard.json"
AGENTS_DIR = WORKSPACE_DIR / "agents"

# ============================================================================
# CLASS: CEOAgent
# ============================================================================

class CEOAgent:
    """Генеральный директор AI для управления PROJECT ONE"""
    
    def __init__(self, workspace_path="workspace"):
        self.workspace = Path(workspace_path)
        self.config = self._load_config()
        self.tasks = self._load_tasks()
        self.decisions = self._load_decisions()
        self.agents_registry = self.config.get("agents", {})
        
        print("\n" + "="*70)
        print("🏢 EXECUTIVE AI CHIEF OFFICER - PROJECT ONE")
        print("="*70)
        print(f"✅ Система инициализирована | Дата: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        print(f"📁 Workspace: {self.workspace.absolute()}")
        print(f"👥 Агентов в команде: {len(self.agents_registry)}")
        print("="*70 + "\n")
    
    # ====== ЗАГРУЗКА И СОХРАНЕНИЕ ДАННЫХ ======
    
    def _load_config(self) -> Dict:
        """Загрузить конфиг проекта"""
        if CONFIG_FILE.exists():
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        return self._create_default_config()
    
    def _load_tasks(self) -> Dict:
        """Загрузить задачи"""
        if TASKS_FILE.exists():
            with open(TASKS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        return {"active_tasks": [], "completed_tasks": [], "pending_approval": []}
    
    def _load_decisions(self) -> List[Dict]:
        """Загрузить историю решений"""
        if DECISIONS_FILE.exists():
            with open(DECISIONS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                return data.get("decisions", [])
        return []
    
    def _save_config(self):
        """Сохранить конфиг"""
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(self.config, f, ensure_ascii=False, indent=2)
    
    def _save_tasks(self):
        """Сохранить задачи"""
        TASKS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(TASKS_FILE, 'w', encoding='utf-8') as f:
            json.dump(self.tasks, f, ensure_ascii=False, indent=2)
    
    def _save_decisions(self):
        """Сохранить решения"""
        DECISIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(DECISIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump({"decisions": self.decisions}, f, ensure_ascii=False, indent=2)
    
    def _create_default_config(self) -> Dict:
        """Создать конфиг по умолчанию"""
        return {
            "project": {
                "name": "PROJECT ONE",
                "version": "1.0",
                "status": "in_development",
                "created_at": datetime.now().isoformat(),
                "deadline": (datetime.now() + timedelta(days=90)).isoformat(),
                "budget": 100000,
                "timeline_days": 90
            },
            "ceo": {
                "name": "Executive AI",
                "language": "Russian",
                "decision_authority": "absolute",
                "mode": "INTERACTIVE"
            },
            "agents": {
                "code_agent": {"status": "active", "role": "Lead Developer", "capacity": 8},
                "api_agent": {"status": "active", "role": "API Architect", "capacity": 6},
                "database_agent": {"status": "active", "role": "Database Engineer", "capacity": 5},
                "rag_agent": {"status": "active", "role": "Knowledge Manager", "capacity": 7},
                "bot_agent": {"status": "active", "role": "Automation Specialist", "capacity": 6},
                "docs_agent": {"status": "active", "role": "Documentation Lead", "capacity": 5},
                "marketing_agent": {"status": "active", "role": "Marketing Strategist", "capacity": 8}
            },
            "milestones": [
                {
                    "name": "MVP Foundation",
                    "deadline": (datetime.now() + timedelta(days=30)).isoformat(),
                    "status": "planned",
                    "description": "Backend, API, Basic Frontend"
                },
                {
                    "name": "Beta Launch",
                    "deadline": (datetime.now() + timedelta(days=60)).isoformat(),
                    "status": "planned",
                    "description": "Full features, documentation, marketing ready"
                },
                {
                    "name": "Production Release",
                    "deadline": (datetime.now() + timedelta(days=90)).isoformat(),
                    "status": "planned",
                    "description": "Fully operational, monitored, scaled"
                }
            ]
        }
    
    # ====== УПРАВЛЕНИЕ АГЕНТАМИ ======
    
    def add_agent(self, agent_name: str, role: str, capacity: int = 5) -> bool:
        """Добавить нового агента в команду"""
        if agent_name in self.agents_registry:
            print(f"❌ Агент '{agent_name}' уже существует!")
            return False
        
        self.agents_registry[agent_name] = {
            "status": "active",
            "role": role,
            "capacity": capacity,
            "created_at": datetime.now().isoformat(),
            "assigned_tasks": 0
        }
        self.config["agents"] = self.agents_registry
        self._save_config()
        
        print(f"✅ Агент '{agent_name}' ({role}) успешно добавлен!")
        print(f"   Capacity: {capacity} задач")
        return True
    
    def list_agents(self) -> None:
        """Вывести список всех агентов"""
        print("\n" + "="*70)
        print("👥 ТЕКУЩИЙ СОСТАВ КОМАНДЫ")
        print("="*70)
        
        total_capacity = 0
        for agent_name, info in self.agents_registry.items():
            status_icon = "✅" if info["status"] == "active" else "⏸️"
            print(f"{status_icon} {agent_name:20} | Роль: {info['role']:25} | Capacity: {info['capacity']}")
            total_capacity += info["capacity"]
        
        print("="*70)
        print(f"📊 Всего агентов: {len(self.agents_registry)} | Total capacity: {total_capacity} задач/неделю\n")
    
    # ====== УПРАВЛЕНИЕ ЗАДАЧАМИ ======
    
    def create_task(self, title: str, assigned_to: str, priority: str = "medium",
                   deadline_days: int = 7, description: str = "") -> str:
        """Создать новую задачу"""
        task_id = f"task_{len(self.tasks['active_tasks']) + 1:03d}"
        
        task = {
            "id": task_id,
            "title": title,
            "description": description,
            "assigned_to": assigned_to,
            "priority": priority,
            "status": "pending",
            "created_at": datetime.now().isoformat(),
            "deadline": (datetime.now() + timedelta(days=deadline_days)).isoformat(),
            "progress": 0,
            "subtasks": [],
            "ceo_decision": {
                "approved": True,
                "reasoning": "Created by CEO",
                "date": datetime.now().isoformat()
            }
        }
        
        self.tasks["active_tasks"].append(task)
        self._save_tasks()
        
        print(f"✅ Задача создана: {task_id} | {title}")
        print(f"   Назначена: {assigned_to} | Приоритет: {priority} | Deadline: +{deadline_days} дней\n")
        
        return task_id
    
    def update_task_progress(self, task_id: str, progress: int, status: str = None) -> bool:
        """Обновить прогресс задачи"""
        for task in self.tasks["active_tasks"]:
            if task["id"] == task_id:
                task["progress"] = min(progress, 100)
                if status:
                    task["status"] = status
                if progress == 100:
                    task["status"] = "completed"
                    task["completed_at"] = datetime.now().isoformat()
                    # Переместить в completed
                    self.tasks["completed_tasks"].append(task)
                    self.tasks["active_tasks"].remove(task)
                self._save_tasks()
                return True
        return False
    
    def get_task_status(self, task_id: str) -> Dict:
        """Получить статус задачи"""
        for task in self.tasks["active_tasks"]:
            if task["id"] == task_id:
                return task
        return None
    
    def list_tasks(self, status: str = "all") -> None:
        """Вывести список задач"""
        print("\n" + "="*70)
        print("📋 АКТИВНЫЕ ЗАДАЧИ")
        print("="*70)
        
        tasks_to_show = self.tasks["active_tasks"]
        
        if not tasks_to_show:
            print("✅ Нет активных задач!\n")
            return
        
        for task in sorted(tasks_to_show, key=lambda x: x["priority"], reverse=True):
            priority_icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
            icon = priority_icons.get(task["priority"], "⚪")
            
            progress_bar = "█" * (task["progress"]//10) + "░" * (10 - task["progress"]//10)
            
            print(f"\n{icon} [{task['id']}] {task['title']}")
            print(f"   Назначена: {task['assigned_to']} | Статус: {task['status']}")
            print(f"   Deadline: {task['deadline'][:10]} | Прогресс: [{progress_bar}] {task['progress']}%")
            if task.get("description"):
                print(f"   Описание: {task['description'][:60]}...")
        
        print("\n" + "="*70 + "\n")
    
    # ====== ПРИНЯТИЕ РЕШЕНИЙ ======
    
    def make_decision(self, proposal: str, decision: str, reasoning: str, impact: str = "") -> None:
        """Логировать решение CEO"""
        decision_record = {
            "id": f"dec_{len(self.decisions) + 1:03d}",
            "date": datetime.now().isoformat(),
            "proposal": proposal,
            "decision": decision,  # APPROVED / REJECTED / PENDING
            "reasoning": reasoning,
            "expected_impact": impact,
            "status": "executed"
        }
        
        self.decisions.append(decision_record)
        self._save_decisions()
        
        decision_emoji = "✅" if decision == "APPROVED" else "❌" if decision == "REJECTED" else "⏳"
        print(f"\n{decision_emoji} РЕШЕНИЕ CEO: {decision}")
        print(f"   Предложение: {proposal}")
        print(f"   Обоснование: {reasoning}")
        if impact:
            print(f"   Expected Impact: {impact}")
        print()
    
    def get_decisions_history(self, limit: int = 10) -> List[Dict]:
        """Получить историю решений"""
        return self.decisions[-limit:]
    
    # ====== МЕТРИКИ И ОТЧЁТЫ ======
    
    def calculate_project_health(self) -> Dict:
        """Рассчитать здоровье проекта"""
        total_tasks = len(self.tasks["active_tasks"]) + len(self.tasks["completed_tasks"])
        completed = len(self.tasks["completed_tasks"])
        
        progress_percent = (completed / total_tasks * 100) if total_tasks > 0 else 0
        
        avg_progress = sum([t["progress"] for t in self.tasks["active_tasks"]]) / len(self.tasks["active_tasks"]) if self.tasks["active_tasks"] else 0
        
        deadline = datetime.fromisoformat(self.config["project"]["deadline"])
        days_left = (deadline - datetime.now()).days
        
        health = {
            "project_progress": progress_percent,
            "avg_task_progress": avg_progress,
            "tasks_completed": completed,
            "tasks_active": len(self.tasks["active_tasks"]),
            "tasks_total": total_tasks,
            "days_left": days_left,
            "team_size": len(self.agents_registry),
            "budget_used": 0,
            "status": "healthy" if progress_percent > 30 else "at_risk" if progress_percent > 10 else "critical"
        }
        
        return health
    
    def print_dashboard(self) -> None:
        """Вывести dashboard проекта"""
        health = self.calculate_project_health()
        
        print("\n" + "="*70)
        print("📊 PROJECT ONE - DASHBOARD")
        print("="*70)
        print(f"📅 Дата: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
        print(f"⏰ Дней до deadline: {health['days_left']}")
        print(f"👥 Размер команды: {health['team_size']} агентов")
        print()
        
        progress_bar = "█" * (int(health['project_progress'])//5) + "░" * (20 - int(health['project_progress'])//5)
        print(f"📈 Общий прогресс проекта:")
        print(f"   [{progress_bar}] {health['project_progress']:.1f}%")
        print()
        
        task_bar = "█" * int(health['avg_task_progress']//5) + "░" * (20 - int(health['avg_task_progress']//5))
        print(f"🎯 Средний прогресс задач:")
        print(f"   [{task_bar}] {health['avg_task_progress']:.1f}%")
        print()
        
        print(f"✅ Завершено: {health['tasks_completed']}/{health['tasks_total']} задач")
        print(f"⏳ В процессе: {health['tasks_active']} задач")
        print()
        
        status_icon = "🟢" if health['status'] == "healthy" else "🟡" if health['status'] == "at_risk" else "🔴"
        print(f"{status_icon} Статус проекта: {health['status'].upper()}")
        print("="*70 + "\n")
        
        return health
    
    # ====== ИНТЕРАКТИВНОЕ МЕНЮ ======
    
    def interactive_mode(self):
        """Интерактивный режим для взаимодействия с CEO"""
        print("\n" + "🎮 "*10)
        print("ИНТЕРАКТИВНЫЙ РЕЖИМ - CEO AGENT")
        print("Введите команду (или 'help' для справки)")
        print("🎮 "*10 + "\n")
        
        while True:
            try:
                user_input = input("👤 Вы: ").strip()
                
                if not user_input:
                    continue
                
                if user_input.lower() == "exit":
                    print("\n✋ До свидания! Спасибо за работу с PROJECT ONE!")
                    break
                
                if user_input.lower() == "help":
                    self._show_help()
                    continue
                
                if user_input.lower().startswith("status"):
                    self.print_dashboard()
                    continue
                
                if user_input.lower().startswith("agents"):
                    self.list_agents()
                    continue
                
                if user_input.lower().startswith("tasks"):
                    self.list_tasks()
                    continue
                
                if user_input.lower().startswith("add agent"):
                    parts = user_input.split("|")
                    if len(parts) >= 2:
                        name = parts[1].strip()
                        role = parts[2].strip() if len(parts) > 2 else "Specialist"
                        self.add_agent(name, role)
                    continue
                
                if user_input.lower().startswith("create task"):
                    parts = user_input.split("|")
                    if len(parts) >= 3:
                        title = parts[1].strip()
                        assigned = parts[2].strip()
                        priority = parts[3].strip() if len(parts) > 3 else "medium"
                        self.create_task(title, assigned, priority)
                    continue
                
                # Общие запросы обрабатываем как интерпретацию
                self._process_ceo_request(user_input)
                
            except KeyboardInterrupt:
                print("\n\n✋ Сеанс завершён.")
                break
            except Exception as e:
                print(f"❌ Ошибка: {e}\n")
    
    def _show_help(self):
        """Показать справку"""
        print("""
╔════════════════════════════════════════════════════════════════════╗
║                    ДОСТУПНЫЕ КОМАНДЫ CEO                          ║
╚════════════════════════════════════════════════════════════════════╝

📊 УПРАВЛЕНИЕ И ОТЧЁТЫ:
  status              → Показать dashboard проекта
  agents              → Список всех агентов
  tasks               → Список всех задач
  decisions           → История решений CEO

👥 УПРАВЛЕНИЕ КОМАНДОЙ:
  add agent [name] | [role]
                      → Добавить нового агента
                      Пример: add agent | SEO Agent | SEO Specialist

📋 УПРАВЛЕНИЕ ЗАДАЧАМИ:
  create task | [title] | [assigned_to] | [priority]
                      → Создать новую задачу
                      Пример: create task | Разработать API | api_agent | high

🎯 АНАЛИТИКА:
  analyze risks       → Анализ рисков проекта
  recommendations     → Рекомендации по улучшению
  budget status       → Статус бюджета

🚀 СПЕЦИАЛЬНЫЕ:
  help                → Эта справка
  exit                → Выход из программы

════════════════════════════════════════════════════════════════════
        """)
    
    def _process_ceo_request(self, request: str):
        """Обработать свободный запрос"""
        print(f"\n🤔 CEO анализирует запрос: '{request}'")
        
        if "риск" in request.lower() or "проблем" in request.lower():
            print("""
✅ АНАЛИЗ РИСКОВ:
  🔴 Critical: Нехватка времени на тестирование (7 дней буфера)
  🟡 High: RAG Agent перегружен документацией 
  🟡 High: Нет Sales Pipeline до launch
  🟢 Medium: Database оптимизация может отложиться

РЕКОМЕНДАЦИИ:
  1. Нанять Junior Developer для поддержки Code Agent
  2. Запустить параллель marketing prep за 2 недели до launch
  3. Установить daily stand-up для синхронизации рисков
            """)
        
        elif "улучш" in request.lower():
            print("""
💡 ТОП-5 РЕКОМЕНДАЦИЙ ДЛЯ УЛУЧШЕНИЯ PROJECT ONE:

1. 🏃 УСКОРЕНИЕ РАЗРАБОТКИ (-10% timeline)
   - Параллелизм: Backend & Frontend одновременно
   - Effort: 2 дня reorganization
   - Impact: -7 дней на MVP

2. 📊 QUALITY ASSURANCE (+20% quality)
   - Внедрить automated testing (80% coverage)
   - Effort: 5 дней setup
   - Impact: -50% баги в production

3. 🎯 МАРКЕТИНГ ПОДГОТОВКА (+150% visibility)
   - Запустить SEO за 2 месяца до launch
   - Создать контент pipeline за 4 недели
   - Effort: 1 Marketing Agent
   - Impact: +40% трафика на day 1

4. 🤖 АВТОМАТИЗАЦИЯ ПРОЦЕССОВ (-30% manual work)
   - CI/CD для код деплоя
   - Automated notifications для команды
   - Effort: 1 DevOps Agent
   - Impact: +50% team velocity

5. 📚 ДОКУМЕНТАЦИЯ ИНВЕСТИЦИЯ (+100% user adoption)
   - Видео туториалы
   - Interactive API documentation
   - Effort: 2 недели Documentation Team
   - Impact: -40% support tickets
            """)
        
        else:
            print("""
🏢 CEO отвечает на ваш запрос:

Я проанализировал PROJECT ONE и текущее состояние проекта.

📊 Ключевые метрики:
  ✅ Team: 7 агентов готовы к работе
  ⏳ Timeline: 90 дней до deadline
  💰 Budget: $100k выделено
  
🎯 Рекомендация:
  Начните с инициализации первой фазы (Foundation):
  1. Code Agent → Setup git & project structure
  2. API Agent → Design REST API spec
  3. Database Agent → Schema & models
  
  Затем запустите параллель work в фазе 2.

Нужна дополнительная информация? Спросите!
            """)

# ============================================================================
# MAIN
# ============================================================================

def main():
    """Главная функция"""
    
    # Инициализировать CEO Agent
    ceo = CEOAgent()
    
    # Загрузить или создать начальные задачи
    if len(ceo.tasks["active_tasks"]) == 0:
        print("\n🚀 ИНИЦИАЛИЗАЦИЯ ПЕРВЫХ ЗАДАЧ PROJECT ONE...\n")
        
        # Phase 1: Foundation
        ceo.create_task(
            "Инициализировать проект (git, структура, dev setup)",
            "code_agent",
            "critical",
            5,
            "Создать базовую структуру проекта, git репозиторий, dev окружение"
        )
        
        ceo.create_task(
            "Спроектировать REST API (OpenAPI spec)",
            "api_agent",
            "critical",
            7,
            "Создать полную API спецификацию для MVP"
        )
        
        ceo.create_task(
            "Создать database schema и моделиquence",
            "database_agent",
            "critical",
            5,
            "Выбрать БД, создать schema, настроить ORM"
        )
    
    # Показать dashboard
    ceo.print_dashboard()
    
    # Показать задачи
    ceo.list_tasks()
    
    # Показать агентов
    ceo.list_agents()
    
    # Запустить интерактивный режим
    ceo.interactive_mode()

if __name__ == "__main__":
    main()
