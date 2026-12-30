CC      ?= gcc
PYTHON  ?= python3
SQLITE_DIR := third_party/sqlite-amalgamation-3550000
BUILD   := build

UNAME_S := $(shell uname -s)

CORE_COMMON_SRCS := \
	core/correlate.c \
	core/ext_init.c \
	core/io.c \
	core/jsonw.c \
	core/recorder.c \
	core/vfs.c \
	core/walpeek.c

ifeq ($(UNAME_S),Darwin)
  PLATFORM_SRC := core/platform_macos.c
  EXT_SO       := $(BUILD)/liblockscope.dylib
  SHARED_FLAGS := -dynamiclib -install_name @rpath/liblockscope.dylib
  CFLAGS_BASE  := -std=gnu11 -Wall -Wextra -Werror -O2 -g -fPIC -pthread -Iinclude -I$(SQLITE_DIR)
  LDFLAGS_BASE := -pthread -ldl -lm
else ifneq (,$(findstring MINGW,$(UNAME_S))$(findstring MSYS,$(UNAME_S))$(findstring CYGWIN,$(UNAME_S)))
  PLATFORM_SRC := core/platform_windows.c
  EXT_SO       := $(BUILD)/lockscope.dll
  SHARED_FLAGS := -shared
  CFLAGS_BASE  := -std=gnu11 -Wall -Wextra -Werror -O2 -g -Iinclude -I$(SQLITE_DIR)
  LDFLAGS_BASE := -lm
else
  PLATFORM_SRC := core/platform_linux.c
  EXT_SO       := $(BUILD)/liblockscope.so
  SHARED_FLAGS := -shared
  CFLAGS_BASE  := -std=gnu11 -Wall -Wextra -Werror -O2 -g -fPIC -pthread -Iinclude -I$(SQLITE_DIR) -D_GNU_SOURCE
  LDFLAGS_BASE := -pthread -ldl -lm
endif

ifeq ($(SAN),address)
  CFLAGS_SAN := -fsanitize=address,undefined -fno-omit-frame-pointer
  LDFLAGS_SAN := -fsanitize=address,undefined
else ifeq ($(SAN),thread)
  CFLAGS_SAN := -fsanitize=thread -fno-omit-frame-pointer
  LDFLAGS_SAN := -fsanitize=thread
else
  CFLAGS_SAN :=
  LDFLAGS_SAN :=
endif

CFLAGS  := $(CFLAGS_BASE) $(CFLAGS_SAN)
LDFLAGS := $(LDFLAGS_BASE) $(LDFLAGS_SAN)

CORE_SRCS := $(CORE_COMMON_SRCS) $(PLATFORM_SRC)
EXT_OBJS  := $(patsubst core/%.c,$(BUILD)/ext_%.o,$(CORE_SRCS))
STAT_OBJS := $(patsubst core/%.c,$(BUILD)/stat_%.o,$(CORE_SRCS))

SQLITE_OBJ := $(BUILD)/sqlite3.o
STATIC_LIB := $(BUILD)/liblockscope_static.a

.PHONY: all ext static clean test test-contract test-c test-remediations test-py test-py-int test-java test-regress test-passthrough test-ordering test-e2e test-stress bench-smoke bench eval demo docker-test

all: ext static

$(BUILD):
	@mkdir -p $(BUILD)

$(SQLITE_OBJ): $(SQLITE_DIR)/sqlite3.c | $(BUILD)
	$(CC) -O2 -g -fPIC -pthread -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_LOAD_EXTENSION=1 -DSQLITE_OMIT_DEPRECATED=0 -c $< -o $@

$(BUILD)/ext_%.o: core/%.c include/lockscope.h core/internal.h core/platform.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/stat_%.o: core/%.c include/lockscope.h core/internal.h core/platform.h | $(BUILD)
	$(CC) $(CFLAGS) -DLOCKSCOPE_STATIC=1 -c $< -o $@

ext: $(EXT_SO)

$(EXT_SO): $(EXT_OBJS) | $(BUILD)
	@if [ -n "$(EXT_OBJS)" ]; then \
	  $(CC) $(SHARED_FLAGS) $(CFLAGS_SAN) $(EXT_OBJS) -o $@ $(LDFLAGS); \
	else \
	  echo "No core/*.c sources yet"; \
	fi

static: $(STATIC_LIB)

$(STATIC_LIB): $(STAT_OBJS) $(SQLITE_OBJ) | $(BUILD)
	@if [ -n "$(STAT_OBJS)" ]; then \
	  ar rcs $@ $(STAT_OBJS) $(SQLITE_OBJ); \
	else \
	  ar rcs $@ $(SQLITE_OBJ); \
	fi

test-contract: $(BUILD)/t_contract
	$(BUILD)/t_contract
	PYTHONPATH=analyzer $(PYTHON) -m unittest discover -s tests/py -p "test_contract.py" -v

$(BUILD)/t_contract: tests/c/t_contract.c include/lockscope.h | $(BUILD)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

# Build and run C tests; optionally filter with T=pattern
C_TEST_SRCS := $(wildcard tests/c/t_*.c)
C_TEST_BINS := $(patsubst tests/c/%.c,$(BUILD)/%,$(C_TEST_SRCS))

$(BUILD)/t_%: tests/c/t_%.c $(STATIC_LIB) include/lockscope.h | $(BUILD)
	$(CC) $(CFLAGS) -DLOCKSCOPE_STATIC=1 $< $(STATIC_LIB) -o $@ $(LDFLAGS)

test-c: $(STATIC_LIB) $(EXT_SO) $(C_TEST_BINS)
	@for bin in $(C_TEST_BINS); do \
	  name=$$(basename $$bin); \
	  if [ -z "$(T)" ] || echo "$$name" | grep -q "$(T)"; then \
	    echo "=== RUN $$name ==="; \
	    $$bin || exit 1; \
	  fi; \
	done

test-remediations: $(BUILD)/t_remediations
	$(BUILD)/t_remediations

test-py:
	@if [ -n "$(T)" ]; then \
	  PYTHONPATH=analyzer $(PYTHON) -m unittest discover -s tests/py -p "test_*$(T)*.py" -v; \
	else \
	  PYTHONPATH=analyzer $(PYTHON) -m unittest discover -s tests/py -p "test_*.py" -v; \
	fi

test-passthrough: $(BUILD)/diff_runner $(STATIC_LIB)
	PYTHONPATH=analyzer $(PYTHON) -m unittest tests/py/test_diff.py -v

$(BUILD)/diff_runner: tests/c/diff_runner.c $(STATIC_LIB) | $(BUILD)
	$(CC) $(CFLAGS) -DLOCKSCOPE_STATIC=1 $< $(STATIC_LIB) -o $@ $(LDFLAGS)

test-ordering: $(EXT_SO) $(STATIC_LIB)
	PYTHONPATH=analyzer:. $(PYTHON) tests/e2e/t_ordering.py

test-e2e: $(EXT_SO) $(STATIC_LIB)
	PYTHONPATH=analyzer:. $(PYTHON) -m unittest discover -s tests/e2e -p "test_*.py" -v

test-py-int: $(EXT_SO)
	PYTHONPATH=analyzer:integrations/python:. $(PYTHON) -m unittest tests/py/test_py_integration.py -v

test-java: $(EXT_SO)
	bash integrations/java/run.sh --test

test-regress:
	PYTHONPATH=analyzer:. $(PYTHON) -m unittest tests/py/test_regress.py -v

bench-smoke: $(EXT_SO) $(STATIC_LIB)
	PYTHONPATH=analyzer:. $(PYTHON) bench/run_smoke.py

bench: $(EXT_SO) $(STATIC_LIB)
	bash bench/run_all.sh

eval: $(EXT_SO) $(STATIC_LIB)
	PYTHONPATH=analyzer:. $(PYTHON) bench/run_heldout_eval.py

demo: $(EXT_SO)
	bash examples/demos/run_demo.sh

docker-test:
	docker build -t lockscope:test .

test: test-contract test-c test-py test-regress

clean:
	rm -rf $(BUILD)
