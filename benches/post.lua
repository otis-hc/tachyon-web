wrk.method = "POST"
wrk.body   = '{"name":"John Doe","email":"john@example.com","age":30,"tags":["rust","web","performance"],"active":true}'
wrk.headers["Content-Type"] = "application/json"
