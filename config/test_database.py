from database import get_connection


try:
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO telemetry_logs
        (service_name, pod_name, namespace, severity, message)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id;
    """, (
        "infrastructure-test",
        "test-pod",
        "default",
        "INFO",
        "Python PostgreSQL integration test"
    ))

    record_id = cursor.fetchone()[0]
    conn.commit()

    print(f"Inserted telemetry record: {record_id}")

    cursor.execute("""
        SELECT id, service_name, pod_name, severity, message
        FROM telemetry_logs
        WHERE id = %s;
    """, (record_id,))

    record = cursor.fetchone()

    print("Retrieved record:")
    print(record)

    cursor.close()
    conn.close()

except Exception as e:
    print("Database test failed:")
    print(e)