# Purpose
This software shows the use of an oAuth proxy with AXIS Cloud Connect.
Using an oAuth proxy helps to separate application development from the oAuth communication. Multiple applications can share the proxy. And it would be possible to user authentication for more granular access rights to AXIS Cloud Connect.

The oAuth proxy handles the oAuth communication including refresh tokens.

The browser app serves as a demo app that retrieves access tokens from the oAuth proxy. It lists the organizations, registered devices and tries to grab a snapshot of each device.

## Project layout

    axis-oauth2-proxy/
    ├── Dockerfile
    ├── docker-compose.yml
    ├── requirements.txt
    ├── app/
    │   └── main.py              # proxy application (port 8080)
    └── browser/                      
        ├── Dockerfile
        ├── requirements.txt
        └── main.py              # organizations web app (port 8081)

## Build

    docker compose up --build -d

## oAuth proxy

* Register your oAuth proxy in the ACC ACC Developer Portal. Use http://localhost:8080/connect/callback as the callback URL.
* Open http://localhost:8080
* Configure your credentials that you obtained in the ACC Developer Portal.
* Connect with your organization

## Demo app

* Open http://localhost:8081
* The app will list all organizations.
* Use Device List button to get a detailed list of all registered devices. The app will try to grab a snapshot from each device.
