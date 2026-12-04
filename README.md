# ag-unblock

Снятие региональной блокировки Google Antigravity (2.0 Desktop, IDE, CLI) для Linux и Windows 10.
Без локального прокси, без изменения системного DNS самим скриптом.

## Что делает

Два независимых слоя:

1. **Серверный гейт** («User location is not supported», HTTP 400) снимается
   на уровне системы (DNS-подменой на зарубежные фронтенды Google с подлинным
   TLS-сертификатом или через системный VPN). Инструмент сеть не меняет —
   только проверяет текущее состояние в `status` и `verify`.

2. **Клиентский гейт** (`ineligible`) снимается правкой самих клиентов:
   protobuf-поле переименовывается `ineligible` → `inexigible`. Оба литерала
   по 10 байт, поэтому размер бинарника не меняется и смещения не едут.

## Файлы

- `ag-unblock.py` — версия для Linux
- `ag-unblock-win.py` — версия для Windows 10 (автопоиск путей, учёт блокировки запущенных `.exe`, проверка `verify` на stdlib без внешних утилит)

## Команды

Запуск без аргументов (`python3 ag-unblock.py` / `python ag-unblock-win.py`) открывает встроенный GUI (`tkinter` на Linux / `PySide6` на Windows) с кнопками управления.

### Linux

```bash
python3 ag-unblock.py                              # открыть GUI
python3 ag-unblock.py status [--root <папка>]      # состояние всех целей + DNS
python3 ag-unblock.py apply [--restart] [--root <папка>]  # наложить патчи (с бэкапами)
python3 ag-unblock.py revert [--target X] [--restart]     # откатить к оригиналам
python3 ag-unblock.py auto [--interval 30] [--restart]    # режим автоматического патчинга
python3 ag-unblock.py restart [--root <папка>]            # перезапустить Antigravity / IDE
python3 ag-unblock.py set-root "/opt/antigravity"         # задать корень программы (clear-root — сбросить)
python3 ag-unblock.py verify                       # сетевая проверка доступности gate-хостов
python3 ag-unblock.py dns                          # ротация бесплатных и добавленных DNS-узлов (поиск лучшего)
python3 ag-unblock.py add-dns "https://dns.example.com/dns-query"  # добавить свой резолвер
```

### Windows 10/11

Для запуска GUI на Windows установите `PySide6`:

```powershell
pip install -r requirements.txt
# или: pip install PySide6
```

Перед `apply` / `revert` закройте Antigravity / Antigravity IDE / `agy.exe`, иначе Windows заблокирует перезапись файлов.

```powershell
pythonw ag-unblock-win.py                                      # открыть GUI без окна консоли (сворачивается в трей)
python ag-unblock-win.py status [--root <папка>]
python ag-unblock-win.py apply [--no-node] [--restart] [--root <папка>]
python ag-unblock-win.py revert [--target X] [--restart]
python ag-unblock-win.py auto [--interval 30] [--restart]      # режим автоматического патчинга
python ag-unblock-win.py restart [--root <папка>]              # перезапустить Antigravity / IDE
python ag-unblock-win.py set-root "C:\Path\To\Antigravity"     # задать корень программы (clear-root — сбросить)
python ag-unblock-win.py verify
python ag-unblock-win.py dns                                   # ротация бесплатных и добавленных DNS-узлов
python ag-unblock-win.py add-dns "1.2.3.4"
```

## Что патчится

### Linux

- `/opt/antigravity-Linux/resources/bin/language_server`
- `~/.gemini/bin/agy`
- `~/.local/bin/agy`
- `/opt/antigravity-ide-Linux/resources/app/out/main.js`

### Windows 10

- `%USERPROFILE%\.gemini\bin\agy.exe`, `%USERPROFILE%\.local\bin\agy.exe`
- `language_server*.exe` в `%LOCALAPPDATA%\Programs\Antigravity` / `%ProgramFiles%\Antigravity` / `~/.gemini/antigravity/bin`
- `resources\app\out\main.js` в каталогах установки Antigravity / Antigravity IDE

IDE и CLI используют один и тот же бэкенд (`language_server`), поэтому отдельного language server у IDE нет.

### Правка IDE (JS)

Обработчик входа `confirmUserForService` заменяется на вариант, который при
любом исходе от сервера доходит до `AUTH_SUCCESS` с `userTier: pro`.

Регулярка и payload адаптированы из Unlocker (confeden/Antigravity, `patch_ide.rs`),
дополнительно добавлено:

- **проверка баланса скобок** перед записью: заменяемый участок оставляет тело
  функции открытым (net +1 по `{}`), значит и замена должна давать net +1,
  иначе весь бандл перестаёт парситься;
- **проверка `node --check`** на временной копии до записи на диск (в Windows можно обойти флагом `--no-node`).

При любой неудаче файл не трогается.

## Прочее

- Бэкапы оригиналов сохраняются в `backup/`, имя = `<файл>.<sha1 пути>`.
- Все параметры (корень программы, автопатчинг, интервал проверки, автоперезапуск, «Без Node.js», «Без DNS», автозапуск) вынесены в окно **«Настройки»** и сохраняются в `settings.json`.
- **Корень программы**: можно выбрать корневую папку Antigravity в **«Настройки»** (или через `set-root "<путь>"` / `--root "<путь>"`) — инструмент рекурсивно найдёт нужные `language_server*`, `agy` и `main.js` внутри выбранного каталога. Дополнительные папки/файлы по-прежнему можно добавлять через **«+ Доп. папка»** / `add-path` (`paths.txt`) или `--path`.
- **Автоматический патчинг**: включается в **«Настройки»** (и в меню трея на Windows) или CLI-командой `auto` (`watch`) с флагом `--interval <сек>`. При обновлении Antigravity автоматически обнаруживает и патчит незапатченные файлы.
- **Перезапуск программы**: кнопка **«Перезапуск»** (или CLI `restart`), а также опция **«Автоматически закрывать и перезапускать программу»** (или `--restart`) корректно закрывают запущенные процессы Antigravity перед патчингом/откатом и запускают приложение заново.
- Бесплатные DNS-узлы (Comss.one, Xbox-DNS, Malw.link, Cloudflare, Google, Quad9, AdGuard, Control D) встроены для подбора; свои DoH (`https://...`) или UDP (`ip[:порт]`) резолверы можно добавить в **«Настройки»** → **«+ DNS-резолвер»**, командой `add-dns "<адрес>"` (сохраняется в `resolvers.txt`, поддерживается формат `Имя | адрес`) или флагом `--dns "<адрес>"`.
- Кнопка **«Подбор DNS»** (или команда `dns` / `dns-rotate`) выполняет ротацию по всем резолверам, проверяет TLS-сертификат Google и ответ gate-хоста (`HTTP 401`) и выбирает самый быстрый рабочий узел.
- Режим работы **без DNS** (в **«Настройки»** или флаг `--no-dns` для `status` / `verify`): пропускает проверку DNS-подмены при работе через VPN или только с локальным патчем.
- **Выборочный откат**: кнопка **«Откатить»** в GUI открывает диалог выбора конкретных файлов, а в CLI можно указать фильтр `--target "<имя_или_путь>"` (один или несколько раз).
- `verify` дополнительно проверяет `oauth2.googleapis.com`, внешний IPv4/IPv6 (утечка IPv6), реальную геолокацию Google (`policies.google.com`) и остатки локального редиректа `127.*`.
- Патч слетает при обновлении Antigravity (приложение перезаписывает бинари).
  Лечится повторным запуском `apply`.
- Замена `https_proxy` → `AG_LS_PROXY` намеренно **не** применяется: бинарь
  должен ходить напрямую через системный DNS/VPN, а не через локальный прокси.

## Контрибьюторы

- **Google Gemini** — порт под Windows 10 (`ag-unblock-win.py`), отладка и доработки.
