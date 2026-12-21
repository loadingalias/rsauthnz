// The AuthZEN client of the interop run (A710): go-authzen accepts the metadata of the decision point, then asks one
// evaluation for each case of its input, and one evaluations request for all of them.
// Arguments: the port of the host of the route set, and the secret of the enforcement point.
// Each input line is a case: the subject ID, user verified, the authentication time, the action name, the resource
// type, and the resource ID.
package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"

	authzen "github.com/hstern/go-authzen"
	"github.com/hstern/go-authzen/client"
)

// local sends each request to the host of the route set on this machine. The client still builds each address from
// the origin of the site, and checks the metadata against it.
type local struct{ port string }

func (l local) Do(request *http.Request) (*http.Response, error) {
	request.URL.Scheme, request.URL.Host = "http", "127.0.0.1:"+l.port
	return http.DefaultClient.Do(request)
}

func main() {
	doer := client.WithBearerToken(local{os.Args[1]}, os.Args[2])
	c, err := client.NewClient("https://app.example", client.WithHTTPClient(doer))
	check(err)
	ctx := context.Background()
	metadata, err := c.FetchMetadata(ctx)
	check(err)
	fmt.Println(metadata.AccessEvaluationEndpoint)
	var items []authzen.EvaluationsItem
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		f := strings.Fields(lines.Text())
		properties := fmt.Sprintf(`{"user_verified":%s,"phishing_resistant":%s,"auth_time":%s}`, f[1], f[1], f[2])
		subject := authzen.Subject{Type: "human", ID: f[0], Properties: []byte(properties)}
		action, resource := authzen.Action{Name: f[3]}, authzen.Resource{Type: f[4], ID: f[5]}
		answer, err := c.Evaluate(ctx, &authzen.EvaluationRequest{Subject: subject, Action: action, Resource: resource})
		check(err)
		fmt.Println(answer.Decision)
		items = append(items, authzen.EvaluationsItem{Subject: &subject, Action: &action, Resource: &resource})
	}
	answers, err := c.Evaluations(ctx, &authzen.EvaluationsRequest{Evaluations: items})
	check(err)
	for _, answer := range answers.Evaluations {
		fmt.Println(answer.Decision)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
