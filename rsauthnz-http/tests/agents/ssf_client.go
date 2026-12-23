// The receiver of the interop run of the security events (A711): SSFgo finds the endpoints in the metadata of the site,
// makes a stream, gets each event of the journey of the test and its own verification event, and ends the stream.
// Arguments: the port of the host of the route set, the audience and the secret of the receiver, and the time of the
// site in seconds since the Unix epoch.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	ssf "github.com/idfoundry/ssfgo"
	"github.com/idfoundry/ssfgo/caep"
	"github.com/idfoundry/ssfgo/receiver"
	"github.com/idfoundry/ssfgo/risc"
	"github.com/idfoundry/ssfgo/storage/memstore"
)

// local sends each request to the host of the route set on this machine. The receiver still builds and checks each
// address with the origin of the site.
type local struct{ port string }

func (l local) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.URL.Scheme, request.URL.Host = "http", "127.0.0.1:"+l.port
	return http.DefaultTransport.RoundTrip(request)
}

// agentEnrolled is a type of the site itself, as an application of the receiver declares it.
type agentEnrolled struct{}

func (agentEnrolled) EventType() ssf.EventType {
	return "https://github.com/loadingalias/rsauthnz/blob/main/docs/content/events.md#agent-enrolled-1"
}
func (agentEnrolled) Validate() error { return nil }

// names gives the identifier of each member of subject.
func names(subject ssf.Subject) (all []string) {
	switch s := subject.(type) {
	case ssf.IssSubSubject:
		return []string{s.Subject}
	case ssf.OpaqueSubject:
		return []string{s.ID}
	case ssf.ComplexSubject:
		for _, member := range []ssf.Subject{s.User, s.Session, s.Application} {
			all = append(all, names(member)...)
		}
	}
	return all
}

func main() {
	seconds, err := strconv.ParseInt(os.Args[4], 10, 64)
	check(err)
	registry := ssf.NewRegistry()
	check(errors.Join(caep.Register(registry), risc.Register(registry), ssf.Register[agentEnrolled](registry)))
	ctx := context.Background()
	rx, err := receiver.New(ctx, receiver.Config{
		Issuer:      "https://app.example",
		Audience:    os.Args[2],
		Registry:    registry,
		Algorithms:  []ssf.SignatureAlgorithm{ssf.ES256},
		TokenSource: receiver.StaticToken(os.Args[3]),
		ReplayStore: memstore.NewReplayStore(),
		Assurance:   ssf.AssuranceDevelopment,
		Limits:      receiver.RecommendedLimits(),
		HTTPClient:  &http.Client{Transport: local{os.Args[1]}},
		Now:         func() time.Time { return time.Unix(seconds, 0) },
	})
	check(err)
	var got []string
	for _, kind := range registry.Types() {
		rx.Handle(kind, func(_ context.Context, set ssf.SET) error {
			got = append(got, strings.Join(append([]string{set.JWTID, string(kind)}, names(set.Subject)...), " "))
			return nil
		})
	}
	want := receiver.StreamRequest{Description: "the interop run"}
	stream, err := rx.EnsureStream(ctx, want)
	check(err)
	fmt.Println(stream.StreamID)
	// The test ends this input after its journey.
	_, err = io.Copy(io.Discard, os.Stdin)
	check(err)
	again, err := rx.EnsureStream(ctx, want)
	check(err)
	state, err := rx.Status(ctx, again.StreamID)
	check(err)
	fmt.Println(again.StreamID, state.Status)
	_, err = rx.RequestVerification(ctx, stream.StreamID)
	check(err)
	for more := true; more; {
		polled, err := rx.Poll(ctx, stream, receiver.PollOptions{MaxEvents: 2})
		check(err)
		more = polled.MoreAvailable
	}
	check(rx.Acknowledge(ctx, stream))
	// The order of the identifiers is the order of the commits. A poll gives its events in no order.
	slices.Sort(got)
	for _, line := range got {
		_, event, _ := strings.Cut(line, " ")
		fmt.Println(event)
	}
	last, err := rx.Poll(ctx, stream, receiver.PollOptions{})
	check(err)
	fmt.Println(last.Received, last.MoreAvailable)
	check(rx.DeleteStream(ctx, stream.StreamID))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
