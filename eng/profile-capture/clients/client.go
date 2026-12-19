// Go's net/http with its defaults. Run by CaptureTool.ps1: no argument prints "<version>|<label>", otherwise the inspector's https
// and http addresses.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
)

func main() {
	if len(os.Args) == 1 {
		version := strings.Split(strings.TrimPrefix(strings.Fields(runtime.Version())[0], "go"), ".")
		fmt.Printf("%s|Go %s net/http\n", strings.Join(version[:min(2, len(version))], "."), strings.Join(version, "."))
		return
	}

	for _, address := range os.Args[1:] {
		send("GET", address+"/capture/get", false, "")
		send("GET", address+"/capture/headers", true, "")
		send("POST", address+"/capture/post", true, `{"capture":true}`)
	}

	send("GET", fmt.Sprintf("%s/capture/bytes/%d", os.Args[1], 32<<20), false, "")
}

func send(method, url string, callerHeaders bool, json string) {
	request, err := http.NewRequest(method, url, strings.NewReader(json))
	if err != nil {
		log.Fatal(err)
	}

	if callerHeaders {
		request.Header.Set("X-Capture-B", "b")
		request.Header.Set("X-Capture-A", "a")
	}

	if json != "" {
		request.Header.Set("Content-Type", "application/json")
		request.AddCookie(&http.Cookie{Name: "a", Value: "1"})
		request.AddCookie(&http.Cookie{Name: "b", Value: "2"})
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		log.Fatal(err)
	}

	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil || response.StatusCode != 200 {
		log.Fatal(url, ": ", response.Status, " ", err)
	}
}
