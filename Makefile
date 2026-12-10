.PHONY: demo release
.PHONY: dashboard dashboard-run
dashboard:
	mkdir -p runs
	docker compose up -d --build --wait dashboard

dashboard-run:
	docker compose exec -T dashboard python -m demo run --source archive:partial-3
demo:
	bash scripts/demo.sh

release:
	bash scripts/release.sh
