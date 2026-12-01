# ionet

Header-only C++23 библиотека для TCP: типизированные сообщения, слои сессий (сжатие: Хаффман, LZ4, DEFLATE; шифрование X25519 + ChaCha20-Poly1305), без внешних зависимостей. POSIX (Linux, macOS). GitHub: `lixelv/ionet` (public). Версия 2.1.0. Лицензия MIT.

## Принципы (от владельца)

- **Никаких зависимостей.** Вся криптография и сжатие написаны в репозитории. Не предлагать libsodium/OpenSSL/zlib.
- Слои работают как декораторы: параметр шаблона — это слой ближе к приложению. `EncryptedSession<CompressedSession<PlainSession>>` при отправке сначала сжимает, потом шифрует. `PlainSession` — единственный нешаблонный слой.
- Все сессии наследуют абстрактный `CommonSession`. Ломать API между мажорными версиями можно.
- Проверку подлинности пира (pinning ключа сервера) владелец решил не делать: только эфемерные ключи. В README это прямо указано как ограничение (MITM).

## Структура

```
include/ionet/
  ionet.hpp            umbrella
  version.hpp          IONET_VERSION
  options.hpp          Options: max_frame_size, таймауты
  socket.hpp           RAII Socket: connect (getaddrinfo, таймаут), listen (dual-stack), send_all без SIGPIPE
  serialize.hpp        write_data/read_data, SERIALIZABLE, serialize()/deserialize()
  session/common.hpp   CommonSession (абстрактный), Error, Role, концепт Session, фрейминг
  session/plain.hpp    PlainSession: владеет Socket и Options
  session/compressed.hpp  CompressedSession<Inner> (Хаффман)
  session/lz.hpp          LzSession<Inner> (LZ4)
  session/deflate.hpp     DeflateSession<Inner> (DEFLATE)
  session/encrypted.hpp   EncryptedSession<Inner>: handshake и AEAD-кадры
  client.hpp           Client<S>: connect + handshake_initiator, исключения
  server.hpp           Server<S>: accept_one, listen_loop (поток на соединение), stop(), лимит соединений
  compress/huffman.hpp канонический Хаффман, длина кода ≤ 15
  compress/lz4.hpp     LZ4: байт режима (0 stored / 1 lz4) + u32 размер + стандартный LZ4-блок
  compress/deflate.hpp DEFLATE RFC 1951, сырой поток без zlib-заголовка
  crypto/              util (load/store, secure_zero, ct_equal, Secret<N>), random (getentropy),
                       sha256 (+HMAC, HKDF), chacha20, poly1305, aead, x25519
tests/                 test.hpp (мини-фреймворк: TEST, CHECK, TEST_MAIN) + *_test.cpp
tests/consumer/        проект для проверки find_package после install
example/               чат-сервер и клиент на Encrypted<Compressed<Plain>>
cmake/                 шаблон ionetConfig.cmake
```

## Как устроены слои

- Виртуальные хуки `layer_handshake(Role)`, `layer_encode(Bytes&)`, `layer_decode(Bytes&)` возвращают `Error` (None = успех). Шаблонные `send<T>/recv<T>` не виртуальные, живут в базе и вызывают хуки.
- encode: сначала `inner_.layer_encode`, потом своё; decode: сначала своё, потом `inner_`. handshake: сначала inner.
- Сообщения handshake всех слоёв идут сырыми кадрами по сокету.
- Перед хуками база обменивается `"IONET2:" + stack_name()` и рвёт соединение при несовпадении.
- Любая ошибка, кроме `Deserialize`, закрывает соединение (`fail()`).
- `error_` и `ready_` атомарные: разрешены один отправляющий и один принимающий поток одновременно.

## Протокол шифрования

Обмен эфемерными X25519-ключами (отказ при нулевом секрете), transcript = SHA256(протокол ‖ stack ‖ pub_i ‖ pub_r), HKDF-Extract(salt = transcript), ключи "ionet i2r" / "ionet r2i", подтверждение ключей пустым AEAD-кадром с AD = transcript. Nonce = 4 нулевых байта + u64 LE счётчик по направлению.

## Сжатие

- Три слоя сжатия независимы друг от друга, у каждого свой формат и своё имя в стеке (`Compressed`, `Lz`, `Deflate`). Владелец решил: LZ4 и DEFLATE — отдельные сессии, не связка LZ + Хаффман.
- LZ4: жадный поиск по хеш-таблице 4-байтных последовательностей (размер таблицы растёт с кадром, до 2^16), соблюдаются правила конца блока (последние 5 байт литералы, матч не начинается в последних 12). Декодер требует точного совпадения размера с заголовком и отклоняет размер > 255 × длина блока.
- DEFLATE: хеш-цепочки по окну 32 КиБ (до 128 кандидатов), ленивое сопоставление на один шаг для матчей короче 32, блоки по 16384 символа, для каждого выбирается stored / fixed / dynamic по точной оценке в битах. В каждом дереве минимум два символа, чтобы коды были полными. Декодер в стиле puff (побитовое декодирование канонического кода), принимает неполный код только из одного 1-битного символа.
- Проверено при разработке (не в CI): наш вывод читают zlib 1.3.1 и эталонный lz4, мы читаем zlib уровней 0/1/6/9 и lz4 default/HC. Сжатие DEFLATE на уровне zlib -6. В тестах вшиты векторы от zlib и lz4.
- GCC 14 даёт ложный `-Wstringop-overflow` на побайтовом копировании перекрывающегося матча в `lz4::decompress`, поэтому там копирование удваивающимися кусками через `memcpy`.

## Сборка и тесты

```bash
cmake -B build -DIONET_WERROR=ON -DIONET_BUILD_EXAMPLES=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
# санитайзеры: -DIONET_SANITIZE=address,undefined  или  =thread  (лучше с clang++)
```

В VM установлены cmake 3.31, g++ 14, clang++ 19. Тесты: serialize, crypto (векторы RFC 4231/5869/7748/8439, FIPS 180-4), huffman, lz4, deflate (включая фаззинг и векторы zlib/lz4), session (socketpair), system (TCP), link (две единицы трансляции).

CI (`.github/workflows/ci.yml`): ubuntu gcc/clang и macOS, Debug/Release, `-Werror`, примеры, install + `find_package`; отдельно clang с ASan+UBSan и TSan. Запускается на push в `main` и на любой PR.

## Подводные камни

- GCC 14 даёт ложный `-Wfree-nonheap-object` на `vector::insert` в `huffman::compress`, поэтому там `resize` + `memcpy`.
- `__int128` объявлен через `__extension__`, иначе `-Wpedantic` ругается.
- `Server::stop()` берёт mutex: из обработчика сигнала его не вызывать (в примере используется `sigwait` в отдельном потоке).
- В тестах ждать флага «обработчик запущен», а не `active_connections()`: счётчик растёт до handshake.
- macOS: нет `MSG_NOSIGNAL`, вместо него `SO_NOSIGPIPE`; `getentropy` из `<sys/random.h>`.

## История

- 2026-12-01: версия 2.1.0 (ветка `feat/lz-deflate`, PR): `LzSession` (LZ4) и `DeflateSession` (DEFLATE).
- 2026-12-01: PR #18 — при ошибке сессия делает shutdown сокета, а не close (гонка из issue #17).
- 2026-11-30: версия 2.0.0 (ветка `v2`, PR): новая иерархия сессий, Хаффман, замена криптографии, исправление падений (SIGPIPE, огромные кадры, блокировка accept), RAII-сокеты, CI с санитайзерами, install/find_package, LICENSE.
