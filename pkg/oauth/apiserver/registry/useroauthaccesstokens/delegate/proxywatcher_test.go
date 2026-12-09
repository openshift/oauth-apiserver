package delegate

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"

	oauthapi "github.com/openshift/oauth-apiserver/pkg/oauth/apis/oauth"
)

const testUsername = "test-user"

// startWatcher starts the watcher under test and drains its result channel on cleanup.
func startWatcher(t *testing.T, username string) (*watch.FakeWatcher, *OAuthAccessTokenWatcher) {
	t.Helper()

	fakeWatcher := watch.NewFakeWithChanSize(1, false)
	watcher := newOAuthAccessTokenWatcher(fakeWatcher, username)
	go watcher.Watch(context.Background())

	t.Cleanup(func() {
		watcher.Stop()
		for range watcher.ResultChan() {
		}
	})

	return fakeWatcher, watcher
}

// receiveEvent returns the next event forwarded by the watcher.
func receiveEvent(t *testing.T, watcher *OAuthAccessTokenWatcher) watch.Event {
	t.Helper()

	select {
	case event, ok := <-watcher.ResultChan():
		if !ok {
			t.Fatal("watcher result channel closed unexpectedly")
		}
		return event
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a watch event")
		return watch.Event{}
	}
}

func TestOAuthAccessTokenWatcherForwardsBookmarkAndOwnedToken(t *testing.T) {
	fakeWatcher, watcher := startWatcher(t, testUsername)

	fakeWatcher.Action(watch.Bookmark, &oauthapi.OAuthAccessToken{
		ObjectMeta: metav1.ObjectMeta{
			ResourceVersion: "42",
			Annotations:     map[string]string{metav1.InitialEventsAnnotationKey: "true"},
		},
	})

	event := receiveEvent(t, watcher)
	if event.Type != watch.Bookmark {
		t.Fatalf("event type = %v, want %v", event.Type, watch.Bookmark)
	}
	bookmark, ok := event.Object.(*oauthapi.UserOAuthAccessToken)
	if !ok {
		t.Fatalf("bookmark object type = %T, want *oauthapi.UserOAuthAccessToken", event.Object)
	}
	if bookmark.ResourceVersion != "42" {
		t.Errorf("bookmark resource version = %q, want %q", bookmark.ResourceVersion, "42")
	}
	if bookmark.Annotations[metav1.InitialEventsAnnotationKey] != "true" {
		t.Errorf("initial events end annotation = %q, want %q", bookmark.Annotations[metav1.InitialEventsAnnotationKey], "true")
	}

	fakeWatcher.Action(watch.Added, &oauthapi.OAuthAccessToken{
		ObjectMeta: metav1.ObjectMeta{Name: "sha256~owned-token", ResourceVersion: "43"},
		UserName:   testUsername,
	})

	event = receiveEvent(t, watcher)
	if event.Type != watch.Added {
		t.Fatalf("event type = %v, want %v", event.Type, watch.Added)
	}
	token, ok := event.Object.(*oauthapi.UserOAuthAccessToken)
	if !ok {
		t.Fatalf("token object type = %T, want *oauthapi.UserOAuthAccessToken", event.Object)
	}
	if token.Name != "sha256~owned-token" || token.ResourceVersion != "43" {
		t.Errorf("token name/resource version = %q/%q, want %q/%q", token.Name, token.ResourceVersion, "sha256~owned-token", "43")
	}
}

func TestOAuthAccessTokenWatcherFiltersEventsForOtherUsers(t *testing.T) {
	testCases := []struct {
		name  string
		token *oauthapi.OAuthAccessToken
	}{
		{
			name: "token owned by another user",
			token: &oauthapi.OAuthAccessToken{
				ObjectMeta: metav1.ObjectMeta{Name: "sha256~other-token", ResourceVersion: "42"},
				UserName:   "another-user",
			},
		},
		{
			name: "token without hashed name",
			token: &oauthapi.OAuthAccessToken{
				ObjectMeta: metav1.ObjectMeta{Name: "unhashed-token", ResourceVersion: "43"},
				UserName:   testUsername,
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeWatcher, watcher := startWatcher(t, testUsername)

			// A valid sentinel must be the first forwarded event if the preceding
			// event is filtered correctly.
			fakeWatcher.Action(watch.Added, tc.token)
			fakeWatcher.Action(watch.Added, &oauthapi.OAuthAccessToken{
				ObjectMeta: metav1.ObjectMeta{Name: "sha256~owned-token", ResourceVersion: "44"},
				UserName:   testUsername,
			})

			event := receiveEvent(t, watcher)
			token, ok := event.Object.(*oauthapi.UserOAuthAccessToken)
			if !ok {
				t.Fatalf("event object type = %T, want *oauthapi.UserOAuthAccessToken", event.Object)
			}
			if token.Name != "sha256~owned-token" {
				t.Fatalf("first forwarded token = %q, want valid sentinel %q", token.Name, "sha256~owned-token")
			}
		})
	}
}

func TestOAuthAccessTokenWatcherBookmarkWithUnexpectedObject(t *testing.T) {
	fakeWatcher, watcher := startWatcher(t, testUsername)

	fakeWatcher.Action(watch.Bookmark, &oauthapi.OAuthAccessTokenList{})

	event := receiveEvent(t, watcher)
	if event.Type != watch.Error {
		t.Fatalf("event type = %v, want %v", event.Type, watch.Error)
	}
	status, ok := event.Object.(*metav1.Status)
	if !ok {
		t.Fatalf("event object type = %T, want *metav1.Status", event.Object)
	}
	if status.Reason != metav1.StatusReasonInternalError {
		t.Errorf("status reason = %q, want %q", status.Reason, metav1.StatusReasonInternalError)
	}
}

func TestOAuthAccessTokenWatcherStopDuringBookmarkSend(t *testing.T) {
	for _, tc := range []string{"Stop", "context cancellation"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			fakeWatcher := watch.NewFake()
			watcher := newOAuthAccessTokenWatcher(fakeWatcher, testUsername)

			watchDone := make(chan struct{})
			go func() {
				defer close(watchDone)
				watcher.Watch(ctx)
			}()
			fakeWatcher.Action(watch.Bookmark, &oauthapi.OAuthAccessToken{
				ObjectMeta: metav1.ObjectMeta{
					ResourceVersion: "42",
					Annotations:     map[string]string{metav1.InitialEventsAnnotationKey: "true"},
				},
			})

			// Give the watcher time to park on the unbuffered outgoing send.
			time.Sleep(50 * time.Millisecond)
			if tc == "Stop" {
				watcher.Stop()
			} else {
				cancel()
			}

			timeout := time.After(2 * time.Second)
			select {
			case <-watchDone:
			case <-timeout:
				t.Fatal("watcher did not return after stop")
			}

			if _, ok := <-watcher.ResultChan(); ok {
				t.Fatal("watcher result channel is not closed")
			}
		})
	}
}
