SELECT service_name, level, message, timestamp
FROM incident_copilot.application_logs
ORDER BY timestamp DESC
LIMIT 5;