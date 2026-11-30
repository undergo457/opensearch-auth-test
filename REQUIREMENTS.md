# Opensearch Auth test environment
The purpose of this environment is to make a  representive environment. The environment will have the requirements listed below
## Requirements
- Opensearch
- Opensearch Dashboards
- Keeycloak
- Token Exchange Service

## What is the token exchange service
It is a service written in GO with Echo HTTP, that is compliant to the token exchange RFC. It should allow for additional metadata to be aded mainly session_id. It should also support downscoping submitting a list of groups that are the limit of what the resulting token can contain. It should also have a proxied  JWKS endpoint which returns both Keycloak and the token exchange services keys.

## Group Names
Groups should be a large amount of keys like A1000, A1001, A1002, etc.

DLS should be enabled on opensearch based on the groups.

## Logging
If possible with opensearch you should return the session id in the log line if it is in the JWT.