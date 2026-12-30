# kcore-refcount-guard. Run as root on the host.
NAME := kcore-refcount-guard
CONF := /etc/$(NAME).conf
export HOME ?= /root
export CGO_ENABLED := 0
.DEFAULT_GOAL := help
# Not phony: a binary built elsewhere and copied here is used as it is.
build: $(NAME)
$(NAME): main.go go.mod
	go build -trimpath -buildvcs=false -ldflags='-s -w' -o $(NAME) .
.PHONY: help build test check install uninstall set log
help:
	@echo "make test | check | install | set MODE=watch|reboot | set MAILTO=you@example.com | log | uninstall"
test:
	go vet ./... && go test ./...
check: build
	./$(NAME) -check
install: check
	install -m 755 $(NAME) /usr/local/sbin/
	[ -e $(CONF) ] || install -m 600 $(NAME).conf $(CONF)
	install -m 644 $(NAME).service /etc/systemd/system/
	! command -v restorecon >/dev/null || restorecon -F /usr/local/sbin/$(NAME) /etc/systemd/system/$(NAME).service $(CONF)
	systemctl daemon-reload
	systemctl enable $(NAME)
	systemctl restart $(NAME)
	@sleep 1; systemctl is-active $(NAME)
set:
	@for k in MODE WARN LIMIT INTERVAL_MS MAILTO; do \
	    v=$$(printenv $$k) || continue; \
	    case "$$k$$v" in *[!A-Za-z0-9@._+-]*) echo "bad $$k"; exit 1;; esac; \
	    sed -i "s|^$$k=.*|$$k=$$v|" $(CONF); done
	systemctl restart $(NAME)
	@sleep 1; systemctl is-active $(NAME); grep -E '^[A-Z]' $(CONF)
log:
	journalctl -u $(NAME) --no-pager -n 30
uninstall:
	-systemctl disable --now $(NAME)
	rm -f /etc/systemd/system/$(NAME).service /usr/local/sbin/$(NAME) $(CONF)
	rm -rf /var/lib/$(NAME)
	systemctl daemon-reload
