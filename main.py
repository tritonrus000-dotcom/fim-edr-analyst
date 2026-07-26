import os
import sys
import time
import json
import socket
import threading
from datetime import datetime
import customtkinter as ctk
from tkinter import ttk  # Используем для создания таблицы
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# Инициализация темы оформления
ctk.set_appearance_mode("Dark")  # Принудительно темная тема для стиля ИБ
ctk.set_default_color_theme("blue")

# Укажи здесь свой реальный API ключ
VT_API_KEY = "ВАШ ТОКЕН  VIRUS TOTAL"

DANGEROUS_EXTENSIONS = [".exe", ".dll", ".sys", ".bat", ".ps1", ".vbs", ".scr", ".msi", ".cmd", ".jar",]
IGNORED_DIR_KEYWORDS = ["temp", "tmp", "cache", "appdata\\local", "google\\chrome", "/var/log", ".git",]
IGNORED_EXTENSIONS = [".tmp", ".log", ".bak", ".old", ".chk", ".crdownload"]


class UniversalFIMHandler(FileSystemEventHandler):
    """Обработчик событий, который теперь передает структурированные данные в таблицу"""

    def __init__(self, ui_table_callback):
        super().__init__()
        self.ui_table_callback = ui_table_callback
        self.hostname = socket.gethostname()  # Автоматически определяем имя ПК

    def is_ignored(self, path):
        path_lower = path.lower()
        if any(keyword in path_lower for keyword in IGNORED_DIR_KEYWORDS):
            return True
        if any(path_lower.endswith(ext) for ext in IGNORED_EXTENSIONS):
            return True
        return False

    def process_event(self, event_type, is_directory, src_path, destination="-"):
        if self.is_ignored(src_path):
            return

        # Формируем структурированные данные для отправки в таблицу
        event_data = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "event": event_type,
            "computer": self.hostname,
            "object_type": "Папка" if is_directory else "Файл",
            "path": (
                os.path.abspath(src_path)
                if not destination or destination == "-"
                else f"{os.path.abspath(src_path)} -> {os.path.abspath(destination)}"
            ),
            "verdict": "Пропущено",
        }

        # Безопасно извлекаем путь к файлу как строку, даже если прилетел кортеж
        path_str = str(src_path)
        file_ext = os.path.splitext(path_str)[1].lower()

        if not is_directory and file_ext in DANGEROUS_EXTENSIONS:
            event_data["verdict"] = "Анализ VT..."
            # Сразу выводим временную строчку в таблицу, пока идет сеть
            self.ui_table_callback(event_data)
            # Запускаем проверку в отдельном потоке
            threading.Thread(
                target=self.check_virus_total, args=(path_str, event_data), daemon=True
            ).start()
        else:
            # Если файл не опасный, сразу добавляем строку в таблицу
            self.ui_table_callback(event_data)

    def calculate_sha256(self, file_path):
        import hashlib

        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except:
            return None

    def check_virus_total(self, file_path, event_data):
        if not VT_API_KEY or "ТВОЙ" in VT_API_KEY:
            event_data["verdict"] = "VT отключен"
            self.ui_table_callback(event_data)
            return

        file_hash = self.calculate_sha256(file_path)
        if not file_hash:
            event_data["verdict"] = "Файл заблокирован ОС"
            self.ui_table_callback(event_data)
            return

        time.sleep(1.5)  # Пауза для обхода лимитов бесплатного API
        url = f"https://virustotal.com{file_hash}"
        headers = {"x-apikey": VT_API_KEY, "accept": "application/json"}

        try:
            import requests

            response = requests.get(url, headers=headers, timeout=5)
            if response.status_code == 200:
                stats = response.json()["data"]["attributes"]["last_analysis_stats"]
                malicious = stats["malicious"]
                total = sum(stats.values())
                event_data["verdict"] = (
                    f"ОПАСНО ({malicious}/{total})"
                    if malicious > 0
                    else f"ЧИСТЫЙ (0/{total})"
                )
            elif response.status_code == 404:
                event_data["verdict"] = "UNKNOWN (Новый файл)"
            else:
                event_data["verdict"] = f"Код сервера: {response.status_code}"
        except Exception:
            event_data["verdict"] = "Ошибка сети"

        # Обновляем эту же строку в таблице финальным вердиктом
        self.ui_table_callback(event_data)

    # Привязка функций к библиотеке watchdog
    def on_created(self, event):
        self.process_event("CREATED", event.is_directory, event.src_path)

    def on_deleted(self, event):
        self.process_event("DELETED", event.is_directory, event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.process_event("MODIFIED", event.is_directory, event.src_path)

    def on_moved(self, event):
        self.process_event("MOVED", event.is_directory, event.src_path, event.dest_path)


class FimApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SOC Dashboard: Real-Time EDR/FIM Monitor")
        self.geometry("1150x600")
        self.observer = None
        self.is_monitoring = False
        self.default_path = "C:\\" if sys.platform.startswith("win") else "/"
        self.setup_ui()

    def setup_ui(self):
        # ВЕРХНЯЯ ПАНЕЛЬ
        self.top_frame = ctk.CTkFrame(self)
        self.top_frame.pack(padx=20, pady=15, fill="x")

        # Текстовое поле для ввода пути (возвращаем на место)
        self.path_entry = ctk.CTkEntry(self.top_frame, width=400)
        self.path_entry.insert(0, self.default_path)
        self.path_entry.pack(side="left", padx=10, pady=10)
        # Кнопка запуска/остановки мониторинга
        self.btn_toggle = ctk.CTkButton(
            self.top_frame,
            text="Запустить мониторинг",
            fg_color="#2b8c43",
            hover_color="#1e612f",
            command=self.toggle_monitoring,
        )
        self.btn_toggle.pack(side="right", padx=5, pady=10)

        # Кнопка экспорта в CSV
        self.btn_csv = ctk.CTkButton(
            self.top_frame,
            text="Экспорт CSV",
            fg_color="#34495e",
            hover_color="#2c3e50",
            width=100,
            command=self.export_to_csv,
        )
        self.btn_csv.pack(side="right", padx=5, pady=10)

        # Кнопка экспорта в JSON
        self.btn_json = ctk.CTkButton(
            self.top_frame,
            text="Экспорт JSON",
            fg_color="#34495e",
            hover_color="#2c3e50",
            width=100,
            command=self.export_to_json,
        )
        self.btn_json.pack(side="right", padx=5, pady=10)

        # КОНТЕЙНЕР ДЛЯ ТАБЛИЦЫ
        self.table_frame = ctk.CTkFrame(self)
        self.table_frame.pack(padx=20, pady=10, fill="both", expand=True)

        # Стилизация таблицы под темную тему
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#2a2a2a",
            foreground="white",
            fieldbackground="#2a2a2a",
            rowheight=26,
            font=("Calibri", 11),
        )
        style.configure(
            "Treeview.Heading",
            background="#1f1f1f",
            foreground="white",
            relief="flat",
            font=("Calibri", 11, "bold"),
        )
        style.map("Treeview", background=[("selected", "#1f538d")])

        # Колонки
        columns = ("time", "event", "computer", "type", "path", "verdict")
        self.tree = ttk.Treeview(self.table_frame, columns=columns, show="headings")

        self.tree.heading("time", text="Время")
        self.tree.heading("event", text="Событие")
        self.tree.heading("computer", text="Имя ПК")
        self.tree.heading("type", text="Тип")
        self.tree.heading("path", text="Путь к объекту")
        self.tree.heading("verdict", text="Вердикт VirusTotal")

        self.tree.column("time", width=80, anchor="center")
        self.tree.column("event", width=90, anchor="center")
        self.tree.column("computer", width=110, anchor="center")
        self.tree.column("type", width=70, anchor="center")
        self.tree.column("path", width=550, anchor="w")
        self.tree.column("verdict", width=180, anchor="center")

        # Скроллбар
        scrollbar = ttk.Scrollbar(
            self.table_frame, orient="vertical", command=self.tree.yview
        )
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Цветовые теги для строк
        self.tree.tag_configure("CREATED", foreground="#2ecc71")
        self.tree.tag_configure("DELETED", foreground="#e74c3c")
        self.tree.tag_configure(
            "WARNING", background="#7b241c", foreground="white"
        )  # Если вирус — вся строка красная
        self.tree.tag_configure("UNKNOWN", foreground="#f39c12")
        self.tree.tag_configure("MOVED", foreground="#3498db")  # Ярко-синий

    def add_to_table(self, data):
        """Интеллектуальное добавление или обновление ячеек в таблице"""
        # Если такой путь уже есть в таблице и он ждал анализ ("Анализ VT..."),
        # мы просто обновляем вердикт в этой строке, не создавая дубликат
        for item in self.tree.get_children():
            row_values = self.tree.item(item)["values"]
            if (
                len(row_values) >= 6
                and str(row_values[4]) == str(data["path"])
                and "Анализ VT..." in str(row_values[5])
            ):
                self.tree.set(item, column="verdict", value=data["verdict"])
                # Меняем цвет строки в зависимости от результата
                if "ОПАСНО" in data["verdict"]:
                    self.tree.item(item, tags=("WARNING",))
                elif "UNKNOWN" in data["verdict"]:
                    self.tree.item(item, tags=("UNKNOWN",))
                return

        # Если это новое событие — определяем его базовый цвет
        row_tag = data["event"]
        if "UNKNOWN" in data["verdict"]:
            row_tag = "UNKNOWN"
        if "ОПАСНО" in data["verdict"]:
            row_tag = "WARNING"

        # Получаем тип объекта безопасно (проверяем оба возможных ключа)
        obj_type = data.get("type") or data.get("object_type") or "Файл"

        # Вставляем новую запись в самый верх таблицы (индекс 0)
        self.tree.insert(
            "",
            0,
            values=(
                data["time"],
                data["event"],
                data["computer"],
                obj_type,
                data["path"],
                data["verdict"],
            ),
            tags=(row_tag,),
        )

    def toggle_monitoring(self):
        if not self.is_monitoring:
            target_path = self.path_entry.get().strip()
            if not os.path.exists(target_path):
                return
            self.is_monitoring = True
            self.btn_toggle.configure(
                text="Остановить", fg_color="#cc3333", hover_color="#992222"
            )
            self.path_entry.configure(state="disabled")
            self.monitor_thread = threading.Thread(
                target=self.start_watchdog, args=(target_path,), daemon=True
            )
            self.monitor_thread.start()
        else:
            self.is_monitoring = False
            self.btn_toggle.configure(
                text="Запустить мониторинг", fg_color="#2b8c43", hover_color="#1e612f"
            )
            self.path_entry.configure(state="normal")
            if self.observer:
                self.observer.stop()
                self.observer.join()

    def start_watchdog(self, path):
        event_handler = UniversalFIMHandler(ui_table_callback=self.add_to_table)
        self.observer = Observer()
        self.observer.schedule(event_handler, path=path, recursive=True)
        self.observer.start()
        while self.is_monitoring:
            time.sleep(0.5)

    def on_closing(self):
        self.is_monitoring = False
        if self.observer:
            self.observer.stop()
        self.destroy()

    def get_desktop_path(self, filename):
        """Безопасно определяет путь к Рабочему столу текущего пользователя"""
        desktop = os.path.join(os.path.join(os.path.expanduser("~")), "Desktop")
        # Генерируем уникальное имя с текущей датой, чтобы файлы не перезаписывали друг друга
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        name, ext = os.path.splitext(filename)
        return os.path.join(desktop, f"{name}_{timestamp}{ext}")

    def export_to_json(self):
        """Выгружает все данные из таблицы в JSON-файл"""
        items = self.tree.get_children()
        if not items:
            return  # Если таблица пустая, ничего не делаем

        log_list = []
        for item in items:
            row = self.tree.item(item)["values"]
            if len(row) >= 6:  # Проверяем, что в строке есть все данные
                log_entry = {
                    "time": row[0],
                    "event": row[1],
                    "computer": row[2],
                    "type": row[3],
                    "path": row[4],
                    "verdict": row[5],
                }
                log_list.append(log_entry)

        file_path = self.get_desktop_path("#_DATA_LOGI_SYSTEM.json")
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(log_list, f, ensure_ascii=False, indent=4)
            print(f"[+] Отчет успешно сохранен в JSON: {file_path}")
        except Exception as e:
            print(f"[!] Ошибка экспорта в JSON: {str(e)}")

    def export_to_csv(self):
        """Выгружает все данные из таблицы в CSV-файл (читается через Excel)"""
        import csv

        items = self.tree.get_children()
        if not items:
            return

        file_path = self.get_desktop_path("#_DATA_LOGI_SYSTEM.csv")
        headers = [
            "Время",
            "Событие",
            "Имя ПК",
            "Тип объекта",
            "Путь к объекту",
            "Вердикт VirusTotal",
        ]

        try:
            # Открываем файл на Рабочем столе в одну строку
            with open(file_path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(headers)  # Записываем шапку таблицы

                # Записываем строки из таблицы
                for item in items:
                    writer.writerow(self.tree.item(item)["values"])

            print(f"[+] Отчет успешно сохранен в CSV: {file_path}")
        except Exception as e:
            print(f"[!] Ошибка экспорта в CSV: {str(e)}")


if __name__ == "__main__":
    app = FimApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()
