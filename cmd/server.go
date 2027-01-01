package cmd

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/falcosecurity/falco-talon/internal/handler"
	"github.com/falcosecurity/falco-talon/internal/otlp/metrics"
	"github.com/falcosecurity/falco-talon/internal/otlp/traces"

	"github.com/fsnotify/fsnotify"

	"github.com/falcosecurity/falco-talon/actionners"
	"github.com/falcosecurity/falco-talon/configuration"
	k8s "github.com/falcosecurity/falco-talon/internal/kubernetes/client"
	"github.com/falcosecurity/falco-talon/internal/nats"
	ruleengine "github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/notifiers"
	"github.com/falcosecurity/falco-talon/outputs"
	"github.com/falcosecurity/falco-talon/utils"

	"github.com/spf13/cobra"
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Start Falco Talon server",
	Long:  "Start Falco Talon server.",
	Run: func(cmd *cobra.Command, _ []string) {
		configFile, _ := cmd.Flags().GetString("config")
		config := configuration.CreateConfiguration(configFile)
		utils.SetLogFormat(config.LogFormat)
		rulesFiles, _ := cmd.Flags().GetStringArray(rulesStr)
		if len(rulesFiles) != 0 {
			config.RulesFiles = rulesFiles
		}
		rules := ruleengine.ParseRules(config.RulesFiles)
		if rules == nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: invalidRulesStr, Message: rulesStr})
		}

		if !validateRules(rules) {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: invalidRulesStr, Message: rulesStr})
		}

		// init actionners
		if err := actionners.Init(rules); err != nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err.Error(), Message: actionnersStr})
		}

		// init outputs
		if err := outputs.Init(rules); err != nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err.Error(), Message: outputsStr})
		}

		// init notifiers
		notifiers.Init(rules)

		// the rules only become live once everything they need is initialized
		ruleengine.SetRules(rules)

		if rules != nil {
			utils.PrintLog(utils.InfoStr, utils.LogLine{Result: fmt.Sprintf("%v rule(s) has/have been successfully loaded", len(*rules)), Message: initStr})
		}

		if config.WatchRules {
			utils.PrintLog(utils.InfoStr, utils.LogLine{Result: "watch of rules enabled", Message: initStr})
		}

		srv := http.Server{
			Addr:         fmt.Sprintf("%s:%d", config.ListenAddress, config.ListenPort),
			ReadTimeout:  2 * time.Second,
			WriteTimeout: 2 * time.Second,
			Handler:      newHTTPHandler(),
		}

		if config.WatchRules {
			go func() {
				ignore := false
				watcher, err := fsnotify.NewWatcher()
				if err != nil {
					utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err.Error(), Message: rulesStr})
					return
				}
				defer func() { _ = watcher.Close() }()
				for _, i := range config.RulesFiles {
					if err := watcher.Add(i); err != nil {
						utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err.Error(), Message: rulesStr})
						return
					}
				}
				for {
					select {
					case event := <-watcher.Events:
						if event.Has(fsnotify.Write) && !ignore {
							ignore = true
							go func() {
								time.Sleep(1 * time.Second)
								ignore = false
							}()
							utils.PrintLog(utils.InfoStr, utils.LogLine{Result: "changes detected", Message: rulesStr})
							newRules := ruleengine.ParseRules(config.RulesFiles)
							if newRules == nil {
								utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: invalidRulesStr, Message: rulesStr})
								break
							}

							if newRules != nil {
								if !validateRules(newRules) {
									utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: invalidRulesStr, Message: rulesStr})
									break
								}
								// Everything the new rules need is initialized
								// before they are published, so a failure here
								// leaves the previous ones running.
								if err := actionners.Init(newRules); err != nil {
									utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err.Error(), Message: actionnersStr})
									break
								}
								if err := outputs.Init(newRules); err != nil {
									utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err.Error(), Message: outputsStr})
									break
								}
								notifiers.Init(newRules)
								ruleengine.SetRules(newRules)
								utils.PrintLog(utils.InfoStr, utils.LogLine{Result: fmt.Sprintf("%v rules have been successfully loaded", len(*newRules)), Message: rulesStr})
							}
						}
					case err := <-watcher.Errors:
						utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err.Error(), Message: rulesStr})
					}
				}
			}()
		}
		// start the local NATS
		ns, err := nats.StartServer(config.Deduplication.TimeWindowSeconds)
		if err != nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err.Error(), Message: natsStr})
		}
		defer ns.Shutdown()

		// starts a goroutine to get the holder of the lease
		if config.Deduplication.LeaderElection {
			go func() {
				err2 := k8s.Init()
				if err2 != nil {
					utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err2.Error(), Message: leaseStr})
				}
				c, err2 := k8s.GetClient().GetLeaseHolder()
				if err2 != nil {
					utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err2.Error(), Message: leaseStr})
				}
				for {
					s := <-c
					if s == *utils.GetLocalIP() {
						s = "127.0.0.1"
					}
					utils.PrintLog(utils.InfoStr, utils.LogLine{Result: fmt.Sprintf("new leader detected '%v'", s), Message: natsStr})
					err2 = nats.GetPublisher().SetJetStreamContext("nats://" + s + ":4222")
					if err2 != nil {
						utils.PrintLog(utils.ErrorStr, utils.LogLine{Error: err2.Error(), Message: natsStr})
					}
				}
			}()
		}

		// start the consumer for the actionners
		c, err := nats.GetConsumer().ConsumeMsg()

		if err != nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err.Error(), Message: natsStr})
		}
		go actionners.StartConsumer(c)

		utils.PrintLog(utils.InfoStr, utils.LogLine{Result: fmt.Sprintf("Falco Talon is up and listening on %s:%d", config.ListenAddress, config.ListenPort), Message: httpStr})

		ctx := context.Background()
		otelShutdown, err := traces.SetupOTelSDK(ctx)
		if err != nil {
			utils.PrintLog(utils.WarningStr, utils.LogLine{Error: err.Error(), Message: otelTracesStr})
		}
		defer func() {
			if err := otelShutdown(ctx); err != nil {
				utils.PrintLog(utils.WarningStr, utils.LogLine{Error: err.Error(), Message: otelTracesStr})
			}
		}()

		metrics.Init()

		if err := srv.ListenAndServe(); err != nil {
			utils.PrintLog(utils.FatalStr, utils.LogLine{Error: err.Error(), Message: httpStr})
		}
	},
}

func newHTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", metrics.Handler())

	// otelhttp takes the route from the ServeMux pattern (Request.Pattern)
	// for the metrics http.route attribute and the span name.
	mux.HandleFunc("/", handler.MainHandler)
	mux.HandleFunc("/healthz", handler.HealthHandler)

	otelHandler := otelhttp.NewHandler(
		mux,
		"/",
		otelhttp.WithFilter(func(req *http.Request) bool {
			return req.URL.Path == "/"
		}))
	return otelHandler
}
