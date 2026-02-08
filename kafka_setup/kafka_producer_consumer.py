from confluent_kafka import Producer, Consumer

def make_producer(bootstrap: str) -> Producer:
    return Producer({
        "bootstrap.servers": bootstrap,
        "enable.idempotence": True,   # мање шансе за дупликате на retry
        "acks": "all",
        "retries": 10,
        "linger.ms": 50,
        "compression.type": "snappy",
        "client.id": "nvd-cve-producer",
    })

def make_consumer(bootstrap: str, group_id: str) -> Consumer:
    return Consumer({
        "bootstrap.servers": bootstrap,
        "group.id": group_id,
        "auto.offset.reset": "earliest",
        "enable.auto.commit": True,
        "client.id": "nvd-cve-consumer",
    })

def delivery_report(err, msg) -> None:
    if err is not None:
        print(f"[DELIVERY ERROR] {err}")
