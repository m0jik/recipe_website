# Jacob's Grub

A feature-focused recipe sharing experience.

## Table of Contents
- [Programmer's Guide](#programmers-guide)
    - [Purpose](#purpose)
    - [Introduction](#introduction)
    - [Front-End](#front-end)
    - [Back-End](#back-end)
    - [Database](#database)
    - [Other Concerns](#other-concerns)
- [Deployment Guide](#deployment-guide)
    - [Purpose](#purpose-1)
    - [Hardware Used](#hardware-used)
    - [How to Configure Hardware for Self-Host](#how-to-configure-hardware-for-self-host)
    - [Email Configuration](#email-configuration)

## Programmer's Guide

### Purpose

The purpose of this document is to serve as a programmer’s guide for those who wish or are otherwise compelled to continue development on Jacob’s Grub (henceforth referred to as “the project”) under the auspices of [SnugglyCoder](https://github.com/SnugglyCoder) (the sole owner of the project) or a contract/university-level assignment in which he is the proprietor. This will serve as a technical overview of the project itself, the design philosophy behind the code, the tech stack involved, and how it all forms together into one cohesive working program.

### Introduction

The project is a recipe sharing platform built using the Go programming language that can be hosted either through a server (such as AWS or self-hosted) or through one’s localhost by compiling the program through Go’s compiler and executing the generated binary file. The design language is one that prioritizes clean user features and very light hosting costs. All site functions are fulfilled through server-side calls and our front-end is powered by HTMX and CSS. HTMX is an extension of HTML that allows for certain asynchronous programming techniques to be utilized without introducing the complexity for which JavaScript code is infamous. The project’s database is powered by Sqlite3, which means that everything is fairly convenient for development and deployment. In other words, all Go code is compiled into a single binary and the project’s database is all read from a single file.

### Front-End

As stated, our front-end implements HTMX and CSS. The documentation for HTMX can be found [here](https://htmx.org/docs/). Understanding HTMX and AJAX/asynchronous programming as a whole is essential for understanding what’s truly under the hood for the project’s front-end, as there are many subtle, but still crucial, differences between HTMX and standard HTML, so we highly suggest taking at least a cursory look at that documentation. Through HTMX, the project’s front-end can talk to the project’s data structs found further along in the project’s Go code. Not only does this align with development best practices, but this also makes it very straightforward to debug handlers and view request forms as they are sent to the project’s back-end through HTMX.

Each part of the front-end is broken up into its own page, and certain components that repeatedly show up throughout the project are further given their own HTML files. For example, the front-end of the project’s “cookbook” feature has its own HTML file in the project’s repo. Additionally, the project makes use of several different CSS files, the names of each correspond intuitively to whichever part of the project’s front-end they were designed for. For example, the `print_mode.css` file is for the project’s “printing mode” feature.

### Back-End

The project’s sole definitive constraint was to power the project entirely using Go, a programming language developed by Google. The documentation for Go can be found [here](https://go.dev/doc/). Familiarizing oneself with Go is essential to further develop the project, so, as was the case with HTMX, we highly recommend diving deeper into how the Go programming language works. It is a language that prioritizes readability, static typing, intuitive syntax, and high performance. Also, as a fun bit of tangentially relevant trivia, the creation of Go was motivated by its designers hatred of C++. We will not dive line-by-line into how our back-end works (can’t make this too easy now, can we?). What will be explicated is the overarching structure of the Go code that makes the project work.

Firstly, everything starts through the `main.go` file. In `main.go`, you have a variety of handler functions that all correspond to specific URLs that the code uses in order to serve features to the users. These handler functions are implemented in `func main()`. From there, you can search the codebase for references to a particular handler function and identify how its defined. These handler functions are critical, since it is how the server handles data and serves it to the user (Read: server-side hosting), so setting a breakpoint at the start of one of these handler functions and stepping over line by line to see how it works is a great starting point to understanding how each function operates so that one can develop and iterate on the project’s back-end. These handlers are what also call specific HTML templates when utilized. While this codebase seems extensive, it really is not as daunting as it may seem. Once you understand the basics of one handler function, you understand them all.

The other main thing to note about our back-end is the use of data structs. These data structs are the cornerstone of all data handling. This is by design and must not be changed, lest one wishes to incur the wrath of whichever higher power one calls their Creator. When a function is manipulating data, they are doing so through these structs. These structs then, in turn, are used to make calls to the Sqlite3 database whenever necessary. The names of these structs and the names of the data field they handle are fairly intuitive and are consistently implemented in each function when needed, so again, setting a breakpoint and analyzing how a function works line by line will help one understand the purpose and functionality of these structs on a deeper level.

### Database

The database is created through the `sqlite.go` file. This file’s `Migrate` function details the entire schema of the project’s database. If one wishes to play with this database in their own separate Sqlite3 file, they could copy the text of the `schema` var within that function into a Sqlite3 call in a terminal, and you will create a database that mirrors the schema of the project. The function of each table is fairly self-explanatory, as each table’s name corresponds to the section of the project’s data it holds. If one wishes to debug this particular part of the project, we recommend taking the `app.db` file in your locally stored repository, opening it up with Sqlite3, and playing around with it, whether it be by running already existing calls to understand how they work or trying to write some of your own if you’re trying to implement a new function.

### Other Concerns

Dependencies are handled through the `go.mod` file. This is one of the many convenient features of Go and make dependency management much more streamlined compared to other langues like C++. There is also the need to handle one’s own `config.json` file (use `config.json.example` to build such file) through one’s local machine, wherein an email and its password are required in order to handle user authentication. The base URL for said config file should be `http://localhost:8080` when running the program through localhost (NOT when this is being run through a full deployment server). Photos uploaded to the platform are in the `uploads` folder, whether that be on one’s local machine or on the host server. CSS files and other useful static graphics are found in the `statics` folder. Lastly, CI/CD deployment is handled through the `deploy.yml` file. All files mentioned in this section deemed worthy of a deeper understanding can be found in the project’s GitHub repository.

## Deployment Guide

### Purpose

The purpose of this document—authored by [kyaxtell](https://github.com/kyaxtel), [m0jik](https://github.com/m0jik), and [5ylviax](https://github.com/5ylviax), the developers of Jacob’s Grub—is to guide the owner and host of the Jacob’s Grub web-based platform (henceforth referred to as “the project”) on how to set up and deploy the project in a self-hosted environment. It will explicate the hardware used in our deployment environment, how to configure said hardware to successfully host the project, and any other requirements that will need to be fulfilled before being able to host the project.

### Hardware Used

The hardware used in our deployment environment is a Raspberry Pi 5 with 8 gigabytes of RAM. The Pi was configured using a 32 gigabyte micro SD card to contain the operating system and any other data written to and read from the server. The Pi is using the Raspberry Pi OS operating system, a fork of Linux Debian Trixie, which itself uses version 6.12 LTS of the Linux kernel.

### How to Configure Hardware for Self-Host

Configuring the Raspberry Pi 5—and thus any headless computer that will be used as the project’s server, but this guide assumes the use of a Raspberry Pi 5 using headless (terminal only) Raspberry Pi OS, as explained in the previous section—is fairly straightforward and is explained in the following list of steps. Some steps will also concern hardware that is not the Raspberry Pi 5, such as your network’s router. The steps are as follows:

1. Install Raspberry Pi OS onto your [Raspberry Pi 5](https://www.raspberrypi.com/products/raspberry-pi-5/?variant=raspberry-pi-5-8gb), the detailed guide for which can be found [here](https://raspberrytips.com/install-raspberry-pi-os/).
2. Update your Pi using `sudo apt update && sudo apt upgrade`.
3. Install Go onto your Pi using the command `sudo apt install golang`.
4. On your Pi, clone the project’s repo using the command `git clone https://github.com/m0jik/recipe_website.git`.
5. Create/login to your account on [DuckDNS](https://www.duckdns.org/) and create a subdomain.
    - DuckDNS is a free dynamic DNS service that lets users assign a subdomain under duckdns.org to their public IP addresses.
    - We used it to provide the simple URL `https://jacobsgrub.duckdns.org/` for the project within our self-host environment.
6. On your Pi, create and enter a directory for DuckDNS using `mkdir ~/duckdns` and `cd ~/duckdns`.
7. On your Pi, create a script for DuckDNS using `nano duck.sh` and paste `echo url="https://www.duckdns.org/update?domains=<DOMAIN>&token=<TOKEN>" | curl -k -o ~/duckdns/duck.log -K -` into the file.
    - `<DOMAIN>` and `<TOKEN>` will be replaced with the domain you created on DuckDNS and the token it provided you.
8. You’ll need to make the script executable. Still on your Pi, run the command `chmod 700 duck.sh`.
9. Now, you’ll need to create a cron job. On your Pi, run the command `crontag -e` and add the following line at the bottom of the file to update your IP address every five minutes: `*/5 * * * * ~/duckdns/duck.sh >/dev/null 2>&1`.
10. Enter the project directory by using `cd ../recipe_website` on your Pi and compile the program using the command `go build -o recipe_website`.
    - These commands assumes you are still in your `duckdns` directory.
11. You’ll now need to make sure you have a proper config file for the service to function correctly. Copy the `config.json.example` file using the following command: `cp config.json.example config.json`.
12. Use the command `nano config.json` and configure your email and password for the service to use (see [Email Configuration](#email-configuration)).
13. You will also need to set up port forwarding. This will vary from depending on your router, but you need to open port 80 (for HTTP) and port 443 (for HTTPS) for your Pi, both on the TCP protocol. This step will allow traffic connecting to your DuckDNS link to properly route to your server.
14. We will use Nginx to manage incoming traffic. Install it onto your Pi using `sudo apt install nginx`.
15. Your proxy settings are in the default configuration block. We did not change this on our server. Open the configuration file using `sudo nano /etc/nginx/sites-available/default` and paste the following block to ensure incoming requests are properly handled:
```
server {
    server_name jacobsgrub.duckdns.org;
        
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
16. Install Certbot and its dependencies, ensuring that security tokens are handled seamlessly by the server: `sudo apt install certbot python3-certbot-nginx`.
17. Generate and attach your certificate directly to the configuration file, which will be handled through Nginx’s automatic binding command: `sudo certbot --nginx -d jacobsgrub.duckdns.org`.
18. Create a systemd service on your Pi for the application. This will ensure that the website can automatically come back online in case of a sudden reboot. Create the systemd service file using the command `sudo nano /etc/systemd/system/recipe_website.service`.
19. Add the proper contents to your new file. Our systemd service file, for example, is as follows (replace `austin` with the username on your Pi):
```
# /etc/systemd/system/recipe_website.service
[Unit]
Description=Jacob's Grub
After=network.target

[Service]
Type=simple
User=austin
WorkingDirectory=/home/austin/recipe_website
ExecStart=/home/austin/recipe_website/recipe_website
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```
20. Reload the system manager using `sudo systemctl daemon-reload`.
21. Enable the service to start automatically on system boot and launch it immediately using `sudo systemctl enable --now recipe_website.service`. Verify that it is running using `sudo systemctl status recipe_website.service`.
22. You can now load your website from your subdomain, for example, by using the URL like the one used in step 5.

### Email Configuration

The app uses SMTP for account verification and password reset emails.

Configure the SMTP provider in `config.json`, or override it with
`EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_FROM`, and `EMAIL_PASSWORD` environment
variables.
