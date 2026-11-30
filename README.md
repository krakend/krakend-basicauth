# krakend-basicauth

Basic authentication for the [KrakenD](https://www.krakend.io) endpoints. Credentials are checked against bcrypt hashes declared in an `htpasswd` file, in the configuration, or both.

## Configuration

Add the `auth/basic` namespace to the `extra_config` of every endpoint you want to protect. Users declared at service level apply to the endpoints that declare none of their own:

```json
{
  "version": 4,
  "extra_config": {
    "auth/basic": {
      "htpasswd_path": "/etc/krakend/.htpasswd",
      "users": {
        "admin": "$2y$05$HpdPmv2Z3h3skMCVaf/CEep/UUBuhZ..."
      },
      "realm": "My API"
    }
  },
  "endpoints": [
    {
      "endpoint": "/protected",
      "extra_config": {
        "auth/basic": {}
      },
      "backend": [{ "url_pattern": "/__health", "host": ["http://localhost:8080"] }]
    }
  ]
}
```

- `htpasswd_path`: the `htpasswd` file with the users and their bcrypt hashes. KrakenD does not start if the file cannot be read.
- `users`: more users, as username and bcrypt hash. They overwrite the users with the same name in the file. Entries whose value is not a string are logged and ignored; if that leaves no users, the endpoint rejects every request instead of using the service users.
- `realm`: when set, every 401 carries `WWW-Authenticate: Basic realm="<realm>"`, which makes browsers show their login prompt. Without it, the 401 has no `WWW-Authenticate` header. An endpoint without its own realm uses the service one.

Requests without valid credentials get a `401 Unauthorized` with no body.

## Usage

```go
import basicauth "github.com/krakend/krakend-basicauth/gin"

handlerFactory = basicauth.NewHandlerFactory(serviceConfig, logger, handlerFactory)
```
