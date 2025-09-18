CC=cc
CFLAGS=-I.
LDFLAGS=-L../../target/release -lairgap_seed -Wl,-rpath,@executable_path/../../target/release

all: demo

demo: main
	./main

main: main.c seed_core.h
	$(CC) $(CFLAGS) $< $(LDFLAGS) -o $@

clean:
	rm -f main


