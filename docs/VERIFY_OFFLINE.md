# Офлайн-проверка решений аудитором

`marshalix/vault/verify_offline.py` — один файл. Аудитору нужны Python и пакет `cryptography`,
сам Marshall X и доступ к секретам не нужны. Файлы открываются только на чтение.

```bash
pip install cryptography
python verify_offline.py --public-key KEY_HEX --export case.json      # один кейс
python verify_offline.py --public-key KEY_HEX --vault vault.db        # весь журнал
python verify_offline.py --public-key KEY_HEX --vault vault.db --expect-head HASH
```

Открытый ключ банк передаёт аудитору отдельным каналом. Получить его на сервере:

```bash
python -c "import os;from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K;print(K.from_private_bytes(bytes.fromhex(os.environ['MARSHALIX_ED25519_PRIVATE_KEY'])).public_key().public_bytes_raw().hex())"
```

Ключ, записанный внутри проверяемого файла, для проверки не используется: его мог подставить
тот, кто подделал файл.

| Код | Значение |
|---|---|
| 0 | все решения проверены |
| 1 | что-то не подтвердилось, причина в `errors` |
| 2 | файл или ключ не читается |

## Что доказывает и чего не доказывает

- Подпись покрывает **решения** и хеш улик, на которых решение принято.
- Мнения моделей, одобрения людей и результаты выполнения защищены только хеш-цепочкой. Тот,
  кто может переписать весь файл, может пересчитать цепочку. Поэтому запишите `chain_head` и в
  следующий раз передайте его в `--expect-head`, если новых записей не было.
- Решения, подписанные старым способом (HMAC), открытым ключом проверить нельзя. Такой журнал
  проверку не проходит, это не означает подделку.
- Решение после одобрения человеком пока не содержит хеша улик, об этом сообщается в `notes`.
