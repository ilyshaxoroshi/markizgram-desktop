# MarkizGram: защита локальных данных (tdata)

Черновик архитектуры. Код не изменяется до согласования.

## 1. Модель угроз

**Защищаемся от:**

- офлайн-кражи файлов массовыми стилерами (Lumma, RedLine, Vidar и т.п.),
  которые ходят по захардкоженному списку путей и уносят `tdata`;
- попытки открыть украденную копию `tdata` на другой машине/аккаунте.

**Не защищаемся от:**

- вредоноса, работающего под тем же пользователем, пока клиент запущен
  (дамп памяти даёт `localKey`, любой путь и любое шифрование бесполезны);
- кейлоггеров, скриншотов, администратора машины;
- пользователя, который сам скопировал профиль вместе с ключом.

**Важно:** переименование пути — обфускация, а не криптография. Стилер,
который ищет `key_datas`/`user_*` рекурсивно по диску, найдёт данные при любом
имени папки. Реальную защиту даёт только нерасшифровываемость украденной копии
(локальный пароль и/или привязка ключа к устройству).

## 2. Что в коде сейчас

- Рабочая папка: `psAppDataPath()` =
  `%APPDATA%\MarkizGram Desktop\` (`platform/win/specific_win.cpp:244`,
  linux `:688`, mac `:89`); portable-режим через
  `TelegramForcePortable` (`core/launcher.cpp:251`).
- Данные: жёстко `cWorkingDir() + "tdata/"` в двух дублях `BaseGlobalPath()`
  (`storage/storage_domain.cpp:23`, `storage/storage_account.cpp:127`) и ещё
  в ~22 файлах (логи, крэши, словари, темы, ayu-база, апдейтер). Часть кода
  работает с относительным `./tdata/...` после `QDir::setCurrent(cWorkingDir())`.
- Ключ: `key_datas` = `salt (32 байта) + keyEncrypted + infoEncrypted`
  (`Domain::writeAccounts()`, `storage/storage_domain.cpp:214`).
  `keyEncrypted` = `_localKey`, зашифрованный `_passcodeKey`;
  `_passcodeKey = CreateLocalKey(passcode, salt)`.
- **Без пароля** `passcode` пустой, PBKDF2-итераций 1
  (`storage_file_utilities.cpp:302`) — ключ выводится из соли, `tdata`
  расшифровывается офлайн кем угодно.
- `settings` шифруется `CreateLegacyLocalKey("", salt)` — тоже выводимый ключ.
  Там нет ключей аккаунтов, но есть прокси/настройки.
- Запись файлов идёт через `WriteManager` в `name + '0'/'1'` с последующим
  переименованием в `name + 's'` и MD5-подписью заголовка — механизм
  crash-safe, его и используем для миграций.

## 3. Архитектура

Два независимых слоя, включаются по отдельности:

1. **KeyProtection** — чем защищён `_localKey` в `key_datas`.
   Реализации: `Legacy` (как сейчас), `Dpapi` (Windows).
2. **DataPath** — где лежат данные. Реализации: `Standard` (как сейчас),
   `Randomized` (рандомный путь + указатель).

Слои не знают друг о друге: путь резолвится первым, ключ читается уже из
найденной папки. Это позволяет катить их по очереди и откатывать.

---

## Этап 1. DPAPI

### 1.1. Новый модуль

`storage/local_key_protection.h` + `storage/local_key_protection_win.cpp`
(+ stub для остальных платформ).

```cpp
namespace Storage::KeyProtection {

enum class Mode : uchar {
    Legacy = 0,
    DpapiUser = 1,    // CRYPTPROTECT (текущий пользователь)
};

enum class UnprotectStatus : uchar { Ok, Unavailable, Failed };

struct Identity final { QString user; QString machine; }; // хэши

[[nodiscard]] bool Available();
[[nodiscard]] Identity CurrentIdentity();
[[nodiscard]] QByteArray Protect(const QByteArray &data, const QByteArray &salt);
[[nodiscard]] UnprotectResult Unprotect(const QByteArray &blob, const QByteArray &salt);

} // namespace Storage::KeyProtection
```

- `CryptProtectData`/`CryptUnprotectData`, флаг `CRYPTPROTECT_UI_FORBIDDEN`;
- `entropy` = константа приложения + per-install random `protectSalt`
  (не секрет, но привязывает блоб к MarkizGram и к установке);
- в контейнере хранятся хэши имени пользователя и MachineGuid: они позволяют
  отличить чужую учётную запись от повреждённого блоба, не полагаясь на код
  ошибки DPAPI;
- на Linux/mac в v1 — `Legacy` (Keychain/libsecret — отдельная задача).

### 1.2. Формат `key_datas`

Старый порядок (`salt, keyEncrypted, infoEncrypted`) остаётся читаемым.
Новый формат маркируется первым полем:

```
QByteArray marker = "MKG1";   // вместо salt
quint8 mode;                  // KeyProtection::Mode
QByteArray userTag;           // хэш имени пользователя Windows
QByteArray machineTag;        // хэш MachineGuid
QByteArray protectSalt;       // entropy-соль, 32 байта
QByteArray keyBlob;           // DPAPI-блоб с _localKey
QByteArray infoEncrypted;     // как сейчас, всегда под _localKey
```

Чтение:

1. `first = stream >> QByteArray`;
2. если `first == "MKG1"` — новый формат;
3. иначе `first` — это старый `salt`, дальше legacy-разбор без изменений;
4. ошибки различаются: `KeyProtectionStatus` =
   `WrongUser` / `WrongDevice` / `Corrupted` / `Unavailable`, и все они
   возвращают `StartResult::KeyProtectionFailed`, а не `Failed` (иначе
   случился бы `startFromScratch()`);
5. `StartResult::KeyProtectionFailed` обрабатывается отдельно и никогда не
   приводит к автоматическому удалению или перезаписи данных.

Запись (`writeAccounts()`) выбирает режим:

- portable, `-workdir`, `-nokeyprotect`, DPAPI недоступен или задан локальный
  пароль → `Legacy`;
- иначе → `DpapiUser` (по умолчанию). `DpapiMachine` в этап 1 не входит.

### 1.3. Включение защиты и восстановление

Плоская копия `key_datas.legacy` больше не создаётся: при пустом пароле она
почти так же слаба, как исходный файл. Вместо неё создаётся **пакет
восстановления** `key_datas.recovery`, зашифрованный ключом, производным от
сгенерированного recovery key (PBKDF2, сильные итерации).

Порядок включения (запускается только по явному согласию пользователя):

1. сгенерировать recovery key (24 символа), показать его пользователю;
2. собрать protected-контейнер в памяти и проверить его чтением/расшифровкой;
3. записать `key_datas.recovery` и проверить его чтением обратно;
4. записать `key_datas` (синхронно) и проверить чтением с диска;
5. при любой ошибке — откатить `key_datas` в legacy-формат; исходные данные
   остаются доступными.

Восстановление:

1. выбрать файл `key_datas.recovery` и ввести recovery key;
2. проверить пакет (расшифровать `_localKey`, затем `infoEncrypted`);
3. сохранить текущий защищённый файл как `key_datas.protected-<дата>`;
4. записать legacy `key_datas` и перезапустить приложение.

Устройство пакета (`MKR2`): `kdfSalt`, зашифрованные recovery key поля
legacy-обёртки (`salt`, `keyEncrypted`) и **открытый** `infoEncrypted`. Список
аккаунтов обновляется в пакете при каждом `writeAccounts()` без знания
recovery key, поэтому аккаунты, добавленные после миграции, не теряются при
восстановлении. Сам recovery key нигде не хранится.

`key_protection.json` не нужен: режим всегда определяется содержимым
`key_datas`.

### 1.4. Совместимость

- Протокол, сессии, формат `user_data` — без изменений.
- Ванильный Telegram Desktop **не сможет** открыть такой `tdata` (иной формат
  ключа). Экспорт в оригинальный формат — отдельный коммит.
- Portable остаётся legacy: перенос на другой ПК не ломается.

### 1.5. Что не покрыто в v1

- `settings` (правим во втором заходе тем же механизмом: случайный
  `SettingsKey`, обёрнутый DPAPI, плюс миграция `settings`).
- Linux/mac.
- Защита от дампа памяти запущенного процесса.

---

## Этап 2. Рандомный путь к данным

### 2.1. Модуль

`core/data_path.h` + `core/data_path_win.cpp` / `_posix.cpp` / `_mac.mm`.

```cpp
namespace Core::DataPath {

[[nodiscard]] bool Initialize();      // до Logs::start()->mkpath
[[nodiscard]] QString WorkingDir();   // абсолютный, со слешем
[[nodiscard]] QString DataDir();      // WorkingDir + рандомное имя
[[nodiscard]] QString DataDirName();

} // namespace Core::DataPath
```

### 2.2. Резолвинг (по приоритету)

1. `-workdir` / `-datadir` — явное указание, без рандомизации.
2. portable (`TelegramForcePortable` рядом с exe) — как сейчас.
3. указатель (Windows): `HKCU\Software\MarkizGram\Storage`, значение
   `Data` = DPAPI-блоб с JSON `{"v":1,"base":"...","name":"..."}`.
4. указателя нет → создать: `%LOCALAPPDATA%\<8..16>\<8..16>`, записать
   указатель, создать маркер `.markizgram` (UUID установки, не секрет).
5. указатель есть, папки нет → режим восстановления (см. 2.5).

Почему `%LOCALAPPDATA%`, а не `Roaming`: массовые стилеры чаще гребут
Roaming/Desktop/Documents целиком. Скрытые атрибуты не ставим — это поведение
малвари и лишние срабатывания антивируса.

### 2.3. Правки путей

- `BaseGlobalPath()` (обе копии) → `Core::DataPath::DataDir()`.
- Заменить `cWorkingDir() + u"tdata/..."` в ~22 файлах:
  `logs.cpp`, `launcher.cpp`, `crash_report_window.cpp`, `crash_reports.cpp`,
  `chat_helpers/spellchecker_common.cpp`, `core/click_handler_types.cpp`,
  `window/themes/window_theme.cpp`, `core/shortcuts.cpp`,
  `countries/countries_manager.cpp`, `core/ui_integration.cpp`,
  `webauthn/webauthn_common.cpp`, `ui/controls/window_outdated_bar.cpp`,
  `window/notifications_utilities.cpp`, `mtproto/web_proxy/web_proxy_webview.cpp`,
  `core/update_checker.cpp`, `platform/*` (уведомления, трей, linux-file),
  `ayu/ayu_settings.cpp`, `ayu/ayu_lang.cpp`, `ayu/ayu_logo.cpp`,
  `ayu/data/ayu_database.cpp` (сейчас относительный `./tdata/...` → абсолютный).
- Убрать расчёт на `QDir::setCurrent(cWorkingDir())` для путей данных.

### 2.4. Апдейтер

- `updater_win.cpp` уже принимает `-workdir` (`:371`, `:432`) — рабочий каталог
  не меняется, его логика сохраняется.
- `_generateDumpFileAtPath` (`:516`) строит `path + "tdata\\dumps"` — передать
  `-datadir` и использовать его; вызовы из `core/update_checker.cpp` дополнить.
- `tdata\version` (проверка «приложение стартовало») переносим на маркер в
  рабочем каталоге (`tupdates/temp/ready` уже есть) — не завязываться на имя
  папки данных.

### 2.5. Миграция и восстановление

Миграция старого пути (`%APPDATA%\MarkizGram Desktop\tdata`):

1. Копируем дерево в новый каталог (не переносим).
2. Проверяем: совпали размер и число файлов, `key_datas` читается.
3. Только после этого пишем указатель (атомарная запись значения реестра).
4. Старую папку оставляем `kKeepLegacyCopyLaunches = 3` успешных старта,
   затем предлагаем удалить (по умолчанию — оставить, отдельной настройкой).
5. Ошибка старта с новым путём → откат указателя на старую папку + запись в лог.

Восстановление после переустановки Windows (DPAPI-блоб указателя мёртв):

- `-datadir <path>` / `-workdir`;
- диалог «Найти данные»: обход `%LOCALAPPDATA%` и `%APPDATA%` в поиске
  маркера `.markizgram`, выбор найденной установки;
- опционально: указатель, защищённый паролем пользователя (PBKDF2+AES)
  вместо DPAPI — тогда работает и после смены профиля.

### 2.6. Пустышки (опционально, выключено по умолчанию)

- только канонические пути (`%APPDATA%\Telegram Desktop\tdata`,
  `%APPDATA%\AyuGram Desktop\tdata`, `%LOCALAPPDATA%\...`), только если пути нет;
- внутри — `key_datas` из случайных байт и папка-мусор; никаких ссылок на
  реальные данные;
- никогда не трогать существующую чужую установку;
- честно: ломает пользовательские бэкапы «по известному пути» и может
  смущать антивирус. Поэтому по умолчанию выключено.

---

## Этап 3. Порядок старта

```
Launcher::processArguments()
  → Core::DataPath::Initialize()        // указатель → рабочий каталог
  → Logs::start()                       // mkpath(DataDir())
  → Main::Domain::start(passcode)
      → Storage::Domain::startModern()  // новый/legacy формат key_datas
      → KeyProtection::Unprotect()      // DPAPI
```

Правила:

- указатель пишется последним и только после успешной проверки копии;
- ни один шаг не удаляет данные автоматически;
- при любом сомнении — старт с legacy-путём/ключом, а не отказ.

### Матрица отказов

| Указатель | Ключ | Поведение |
|---|---|---|
| нет | legacy | создать рандомный путь, скопировать, указатель |
| есть, папка есть | legacy | прочитать, затем мигрировать ключ на DPAPI |
| есть, папки нет | — | диалог восстановления, не создавать новую молча |
| есть | DPAPI не расшифровался | диалог: backup / «найти данные» / выход |
| нет | DPAPI не расшифровался | невозможно (указатель и ключ в одном каталоге) |

---

## Тестирование

- чистая установка; апгрейд с текущей `tdata`; апгрейд с локальным паролем;
- portable; `-workdir`; `-datadir`;
- смена пользователя Windows; копирование профиля на другой ПК;
- битый/подменённый `key_datas`; битый указатель; потерянный/битый
  `key_datas.recovery`;
- прерывание миграции на каждом шаге (kill -9 между копией и указателем);
- мало места на диске; две копии приложения одновременно;
- обновление клиента (Updater) с рандомным путём;
- переустановка/удаление приложения.

Автотесты — под `Telegram/SourceFiles/test/`: roundtrip `Protect/Unprotect`,
неверная entropy, чтение legacy-формата, идемпотентность миграции (Windows-only
часть — под платформенным guard).

## Ограничения, которые надо принять

- рандомный путь ломает бэкапы и «ручное копирование папки Telegram»;
- DPAPI ломает перенос профиля на другой ПК (кроме `DpapiMachine` и portable);
- ванильный tdesktop не откроет защищённый `tdata`;
- при живом стилере под тем же пользователем защиты нет ни в одном варианте;
- поддержка усложняется: нужен явный путь восстановления и понятные диалоги.

## Оценка объёма

| Этап | Файлов | Риск | Оценка |
|---|---|---|---|
| 1. DPAPI | ~6 (2 новых) | средний | 2–4 дня с тестами |
| 2. Рандомный путь | ~25 (3 новых) + updater | высокий | 5–8 дней |
| 3. Связка + восстановление | ~5 | средний | 2–3 дня |

## Принятые решения

| № | Вопрос | Решение |
|---|---|---|
| 1 | DPAPI по умолчанию | `DpapiUser`, плюс обязательный сценарий восстановления после переустановки системы |
| 2 | Portable | `Legacy`, переносимость важнее привязки |
| 3 | Локальный пароль | `Legacy`, не наслаивать привязку к Windows |
| 4 | Рандомизация | только каталог данных + случайная подпапка; exe/апдейты не трогаем |
| 5 | Пустышки | выключены по умолчанию |
| 6 | Совместимость | аккаунты и протокол без изменений; отдельный экспорт в оригинальный tdata |

Дополнительные ограничения, обязательные к соблюдению:

- DPAPI не считается защитой от стилера в активной сессии пользователя;
- при ошибке расшифровки запрещён автоматический `startFromScratch()`;
- старые файлы никогда не удаляются автоматически: сброс и восстановление
  оставляют исходный файл рядом (`key_datas.protected-*` / `key_datas.locked-*`);
- все миграции обратимы: восстановление из пакета, откат — явное действие;
- перенос профиля должен иметь понятный сценарий восстановления.

## Объём этапа 1 (этот коммит)

- DPAPI `DpapiUser`, portable и локальный пароль остаются `Legacy`.
- Новый формат `key_datas` с маркером `MKG1` и чтением старого формата.
- Пакет восстановления `key_datas.recovery` (`MKR2`) вместо слабой копии;
  список аккаунтов в нём обновляется при каждом `writeAccounts()`.
- `StartResult::KeyProtectionFailed` + `KeyProtectionStatus`
  (`WrongUser` / `WrongDevice` / `Corrupted` / `Unavailable`) и диалог
  восстановления с отдельными текстами.
- Откат: восстановление из пакета (текущий файл остаётся рядом), `-nokeyprotect`,
  явный сброс с сохранением файлов рядом.
- Рандомизация путей, `DpapiMachine`, `settings`, Linux/mac, экспорт в
  оригинальный tdata и тесты под `test/` в этот коммит не входят.

### Статус реализации

Код этапа 1 добавлен: `storage/local_key_protection*`,
`storage/key_recovery*`, изменения `storage/storage_domain*`,
`boxes/key_protection_box*`, интеграция в `core/application*` и
`core/launcher*`, `crypt32` в `Telegram/CMakeLists.txt`. Сборка не
запускалась.
