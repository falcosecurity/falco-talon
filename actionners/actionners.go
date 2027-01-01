package actionners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/codes"

	"github.com/falcosecurity/falco-talon/internal/models"
	"github.com/falcosecurity/falco-talon/internal/otlp/traces"

	"github.com/falcosecurity/falco-talon/outputs"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	lambdaInvoke "github.com/falcosecurity/falco-talon/actionners/aws/lambda"
	calicoNetworkpolicy "github.com/falcosecurity/falco-talon/actionners/calico/networkpolicy"
	ciliumNetworkpolicy "github.com/falcosecurity/falco-talon/actionners/cilium/networkpolicy"
	gcpFunctionCall "github.com/falcosecurity/falco-talon/actionners/gcp/function"
	k8sAnnotation "github.com/falcosecurity/falco-talon/actionners/kubernetes/annotation"
	k8sCordon "github.com/falcosecurity/falco-talon/actionners/kubernetes/cordon"
	k8sDelete "github.com/falcosecurity/falco-talon/actionners/kubernetes/delete"
	k8sDownload "github.com/falcosecurity/falco-talon/actionners/kubernetes/download"
	k8sDrain "github.com/falcosecurity/falco-talon/actionners/kubernetes/drain"
	k8sEvict "github.com/falcosecurity/falco-talon/actionners/kubernetes/evict"
	k8sExec "github.com/falcosecurity/falco-talon/actionners/kubernetes/exec"
	k8sLabel "github.com/falcosecurity/falco-talon/actionners/kubernetes/label"
	k8sLog "github.com/falcosecurity/falco-talon/actionners/kubernetes/log"
	k8sNetworkpolicy "github.com/falcosecurity/falco-talon/actionners/kubernetes/networkpolicy"
	k8sScript "github.com/falcosecurity/falco-talon/actionners/kubernetes/script"
	k8sSysdig "github.com/falcosecurity/falco-talon/actionners/kubernetes/sysdig"
	k8sTcpdump "github.com/falcosecurity/falco-talon/actionners/kubernetes/tcpdump"
	k8sTerminate "github.com/falcosecurity/falco-talon/actionners/kubernetes/terminate"
	"github.com/falcosecurity/falco-talon/configuration"
	talonContext "github.com/falcosecurity/falco-talon/internal/context"
	"github.com/falcosecurity/falco-talon/internal/events"
	"github.com/falcosecurity/falco-talon/internal/nats"
	"github.com/falcosecurity/falco-talon/internal/otlp/metrics"
	"github.com/falcosecurity/falco-talon/internal/rules"
	"github.com/falcosecurity/falco-talon/notifiers"
	"github.com/falcosecurity/falco-talon/utils"
)

type Actionner interface {
	Init() error
	Run(event *events.Event, action *rules.Action) (utils.LogLine, *models.Data, error)
	CheckParameters(action *rules.Action) error
	Checks(event *events.Event, action *rules.Action) error
	Information() models.Information
	Parameters() models.Parameters
}

type Actionners []Actionner

var defaultActionners *Actionners
var enabledActionners *Actionners

const (
	trueStr   string = "true"
	falseStr  string = "false"
	outputStr string = "output"
	eventStr  string = "event"
)

func init() {
	defaultActionners = new(Actionners)
	defaultActionners = ListDefaultActionners()
	enabledActionners = new(Actionners)
}

func ListDefaultActionners() *Actionners {
	if len(*defaultActionners) == 0 {
		defaultActionners.Add(
			k8sTerminate.Register(),
			k8sEvict.Register(),
			k8sLabel.Register(),
			k8sAnnotation.Register(),
			k8sNetworkpolicy.Register(),
			k8sExec.Register(),
			k8sScript.Register(),
			k8sLog.Register(),
			k8sDelete.Register(),
			k8sCordon.Register(),
			k8sDrain.Register(),
			k8sDownload.Register(),
			k8sTcpdump.Register(),
			k8sSysdig.Register(),
			lambdaInvoke.Register(),
			gcpFunctionCall.Register(),
			calicoNetworkpolicy.Register(),
			ciliumNetworkpolicy.Register(),
		)
	}

	return defaultActionners
}

func Init() error {
	rules := rules.GetRules()

	categories := map[string]bool{}
	enabledCategories := map[string]bool{}

	// list actionner categories to init
	for _, i := range *rules {
		for _, j := range i.Actions {
			categories[j.GetActionnerCategory()] = true
		}
	}

	for category := range categories {
		for _, actionner := range *defaultActionners {
			if category == actionner.Information().Category {
				if err := actionner.Init(); err != nil {
					utils.PrintLog(utils.ErrorStr, utils.LogLine{Message: "init", Error: err.Error(), Category: actionner.Information().Category, Status: utils.FailureStr})
					return err
				}
				enabledCategories[category] = true
			}
		}
	}

	for i := range enabledCategories {
		for _, j := range *defaultActionners {
			if i == j.Information().Category {
				enabledActionners.Add(j)
			}
		}
	}

	return nil
}

func (actionners *Actionners) Add(actionner ...Actionner) {
	for _, i := range actionner {
		*actionners = append(*actionners, i)
	}
}

func ListActionners() *Actionners {
	return enabledActionners
}

func (actionners Actionners) FindActionner(fullname string) Actionner {
	if actionners == nil {
		return nil
	}

	for _, i := range actionners {
		if i == nil {
			continue
		}
		if fullname == i.Information().FullName {
			return i
		}
	}
	return nil
}

// addAdditionalContexts enriches the event with every context configured for
// the action. Each failure is logged, and the first one is returned so the
// caller can decide whether the action should still run.
func addAdditionalContexts(mctx context.Context, action *rules.Action, event *events.Event) error {
	actionner := ListDefaultActionners().FindActionner(action.GetActionner())
	if actionner == nil || !actionner.Information().UseContext || len(action.GetAdditionalContexts()) == 0 {
		return nil
	}

	var firstErr error
	for _, i := range action.GetAdditionalContexts() {
		elements, err := talonContext.GetContext(mctx, i, event)
		if err != nil {
			utils.PrintLog(utils.ErrorStr, utils.LogLine{
				Message:   "context",
				Context:   i,
				Rule:      event.Rule,
				Action:    action.GetName(),
				Actionner: action.GetActionner(),
				TraceID:   event.TraceID,
				Error:     err.Error(),
			})
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		event.AddContext(elements)
	}
	return firstErr
}

func runAction(mctx context.Context, rule *rules.Rule, action *rules.Action, event *events.Event) (err error) {
	tracer := traces.GetTracer()

	actionners := ListActionners()
	if actionners == nil {
		return nil
	}

	log := utils.LogLine{
		Message:   "action",
		Rule:      rule.GetName(),
		Event:     event.Output,
		Action:    action.GetName(),
		Actionner: action.GetActionner(),
		TraceID:   event.TraceID,
	}

	if rule.DryRun == trueStr {
		log.Output = "no action, dry-run is enabled"
		utils.PrintLog(utils.InfoStr, log)
		return err
	}

	actionner := actionners.FindActionner(action.GetActionner())
	if actionner == nil {
		log.Status = utils.FailureStr
		log.Error = fmt.Sprintf("unknown actionner '%v'", action.GetActionner())
		utils.PrintLog(utils.ErrorStr, log)
		return fmt.Errorf("unknown actionner '%v'", action.GetActionner())
	}

	// _, span := tracer.Start(mctx, "checks",
	// trace.WithAttributes(attribute.String("check.name", runtime.FuncForPC(reflect.ValueOf(i).Pointer()).Name())))
	_, span := tracer.Start(mctx, "checks")
	if err2 := actionner.Checks(event, action); err2 != nil {
		log.Status = utils.FailureStr
		log.Error = err2.Error()
		utils.PrintLog(utils.ErrorStr, log)
		span.SetStatus(codes.Error, err2.Error())
		span.RecordError(err2)
		span.End()
		return err2
	}
	span.SetStatus(codes.Ok, "all checks passed")
	span.AddEvent("all checks passed")
	span.End()

	var cont bool
	if action.Continue != "" {
		cont, _ = strconv.ParseBool(action.Continue) // can't trigger an error, cause the value is validated before
	} else {
		cont = ListDefaultActionners().FindActionner(action.GetActionner()).Information().Continue
	}
	var ignoreErr bool
	if action.IgnoreErrors != "" {
		cont, _ = strconv.ParseBool(action.IgnoreErrors) // can't trigger an error, cause the value is validated before
	}

	actx, span := tracer.Start(mctx, "action",
		trace.WithAttributes(attribute.String("action.name", action.GetName())),
		trace.WithAttributes(attribute.String("action.actionner", action.GetActionner())),
		trace.WithAttributes(attribute.String("action.description", action.GetDescription())),
		trace.WithAttributes(attribute.Bool("action.continue", cont)),
		trace.WithAttributes(attribute.Bool("action.ignore_errors", ignoreErr)),
		trace.WithAttributes(attribute.String("actionner.Information().Category", action.GetActionnerCategory())),
		trace.WithAttributes(attribute.String("actionner.name", action.GetActionnerName())),
	)
	defer span.End()

	logP := log
	logP.Status = utils.InProgressStr
	utils.PrintLog(utils.InfoStr, logP)

	result, data, err := actionner.Run(event, action)
	span.SetAttributes(attribute.String("action.result", result.Status))
	span.SetAttributes(attribute.String("action.output", result.Output))

	log.Status = result.Status
	if len(result.Objects) != 0 {
		log.Objects = result.Objects
		for i, j := range result.Objects {
			span.SetAttributes(attribute.String("object."+strings.ToLower(i), j))
		}
	}
	if result.Error != "" {
		log.Status = utils.FailureStr
		log.Error = result.Error
	}

	if result.Output != "" {
		log.Output = result.Output
	}

	output := action.GetOutput()
	if output == nil && data != nil {
		log.Output = string(data.Bytes)
	}

	metrics.IncreaseCounter(log)

	if err != nil {
		log.Status = utils.FailureStr
		log.Error = err.Error()
		span.SetStatus(codes.Error, err.Error())
		span.RecordError(err)
		utils.PrintLog(utils.ErrorStr, log)
		go notifiers.Notify(actx, rule, action, event, log)
		return err
	}
	log.Status = utils.SuccessStr
	span.AddEvent(result.Output)
	span.SetStatus(codes.Ok, "action successfully completed")

	utils.PrintLog(utils.InfoStr, log)
	go notifiers.Notify(actx, rule, action, event, log)

	if actionner.Information().RequireOutput {
		octx, span := tracer.Start(actx, outputStr)

		logO := utils.LogLine{
			Message: outputStr,
			Action:  action.GetName(),
			TraceID: event.TraceID,
		}

		if output == nil {
			err = fmt.Errorf("an output is required")
			logO.Status = utils.FailureStr
			logO.Error = err.Error()
			logO.OutputTarget = "n/a"
			utils.PrintLog(utils.ErrorStr, logO)
			metrics.IncreaseCounter(logO)
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}

		if data == nil || len(data.Bytes) == 0 {
			err = fmt.Errorf("empty output")
			logO.Status = utils.FailureStr
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			metrics.IncreaseCounter(logO)
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}

		target := output.GetTarget()
		o := outputs.ListDefaultOutputs().FindOutput(target)
		if o == nil {
			err = fmt.Errorf("unknown output target '%v'", target)
			logO.Status = utils.FailureStr
			logO.OutputTarget = target
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			metrics.IncreaseCounter(logO)
			span.SetAttributes(attribute.String("output.target", target))
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}

		logO.Category = o.Information().Category
		logO.OutputTarget = target

		span.SetAttributes(attribute.String("output.name", o.Information().Name))
		span.SetAttributes(attribute.String("output.category", o.Information().Category))
		span.SetAttributes(attribute.String("output.target", target))

		if err2 := o.Checks(output); err2 != nil {
			logO.Status = utils.FailureStr
			logO.Error = err2.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			metrics.IncreaseCounter(logO)
			span.SetStatus(codes.Error, err2.Error())
			span.RecordError(err2)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err2
		}

		result, err = o.Run(output, data)
		logO.Status = result.Status
		logO.Objects = result.Objects
		if result.Output != "" {
			logO.Output = result.Output
		}
		if result.Error != "" {
			logO.Error = result.Error
		}

		span.SetAttributes(attribute.String("output.status", result.Status))
		span.SetAttributes(attribute.String("output.message", result.Output))

		metrics.IncreaseCounter(logO)

		if err != nil {
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}
		span.SetStatus(codes.Ok, "output successfully completed")
		span.AddEvent(result.Output)

		utils.PrintLog(utils.InfoStr, logO)
		go notifiers.Notify(octx, rule, action, event, logO)
		span.End()
		return nil
	}

	if actionner.Information().AllowOutput && output != nil && data != nil {
		octx, span := tracer.Start(actx, outputStr)

		logO := utils.LogLine{
			Message: outputStr,
			Rule:    rule.GetName(),
			Action:  action.GetName(),
			TraceID: event.TraceID,
		}

		target := output.GetTarget()
		o := outputs.GetOutputs().FindOutput(target)
		if o == nil {
			err = fmt.Errorf("unknown target '%v'", target)
			logO.OutputTarget = target
			logO.Status = utils.FailureStr
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			span.SetAttributes(attribute.String("output.target", target))
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}

		logO.OutputTarget = target
		logO.Category = o.Information().Category

		span.SetAttributes(attribute.String("output.name", o.Information().Name))
		span.SetAttributes(attribute.String("output.category", o.Information().Category))
		span.SetAttributes(attribute.String("output.target", target))

		if len(data.Bytes) == 0 {
			err = fmt.Errorf("empty output")
			logO.Status = utils.FailureStr
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			metrics.IncreaseCounter(logO)
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}

		result, err = o.Run(output, data)
		logO.Status = result.Status
		logO.Objects = result.Objects
		if result.Output != "" {
			logO.Output = result.Output
		}
		if result.Error != "" {
			logO.Error = result.Error
		}

		span.SetAttributes(attribute.String("output.status", result.Status))
		span.SetAttributes(attribute.String("output.message", result.Output))

		metrics.IncreaseCounter(logO)

		if err != nil {
			logO.Error = err.Error()
			utils.PrintLog(utils.ErrorStr, logO)
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
			go notifiers.Notify(octx, rule, action, event, logO)
			span.End()
			return err
		}
		span.SetStatus(codes.Ok, "output successfully completed")
		span.AddEvent(result.Output)

		utils.PrintLog(utils.InfoStr, logO)
		go notifiers.Notify(octx, rule, action, event, logO)
		span.End()
		return nil
	}

	return nil
}

func StartConsumer(eventsC <-chan nats.MessageWithContext) {
	config := configuration.GetConfiguration()
	for {
		m := <-eventsC
		handleEvent(config, m)
	}
}

// handleEvent processes a single consumed event. It recovers from any panic
// raised while handling that event (for example an unexpected type in a Falco
// alert field) so one malformed event is logged and skipped instead of
// terminating the process and taking the whole consumer down.
func handleEvent(config *configuration.Configuration, m nats.MessageWithContext) {
	defer func() {
		if r := recover(); r != nil {
			utils.PrintLog(utils.ErrorStr, utils.LogLine{
				Message: "recovered from panic while processing event",
				Error:   fmt.Sprintf("%v", r),
			})
		}
	}()

	e := m.Data
	ectx := m.Ctx
	var event *events.Event
	d := json.NewDecoder(bytes.NewReader(e))
	d.UseNumber()
	err := d.Decode(&event)
	if err != nil {
		return
	}
	if event == nil {
		return
	}

	log := utils.LogLine{
		Message:  eventStr,
		Event:    event.Rule,
		Priority: event.Priority,
		Output:   event.Output,
		Source:   event.Source,
		TraceID:  event.TraceID,
	}

	enabledRules := rules.GetRules()
	triggeredRules := make([]*rules.Rule, 0)
	for _, i := range *enabledRules {
		if i.CompareRule(event) {
			triggeredRules = append(triggeredRules, i)
		}
	}

	if len(triggeredRules) == 0 {
		return
	}

	if !config.PrintAllEvents {
		utils.PrintLog(utils.InfoStr, log)
	}

	for _, i := range triggeredRules {
		log.Message = "match"
		log.Rule = i.GetName()

		tracer := traces.GetTracer()
		mctx, span := tracer.Start(ectx, "match",
			trace.WithAttributes(attribute.String("event.rule", event.Rule)),
			trace.WithAttributes(attribute.String("event.output", event.Output)),
			trace.WithAttributes(attribute.String("event.source", event.Source)),
			trace.WithAttributes(attribute.String("event.trace_id", event.TraceID)),
			trace.WithAttributes(attribute.String("rule.name", i.GetName())),
			trace.WithAttributes(attribute.String("rule.description", i.GetDescription())),
		)
		span.AddEvent(event.Output, trace.EventOption(trace.WithTimestamp(event.Time)))
		span.SetStatus(codes.Ok, "match detected")
		span.End()

		utils.PrintLog(utils.InfoStr, log)
		metrics.IncreaseCounter(log)

		for _, a := range i.GetActions() {
			e := new(events.Event)
			*e = *event
			i.AddFalcoTalonContext(e, a)
			// An action configured with additional contexts expects them: running
			// it without is not what the rule asks for, so unless the action
			// ignores errors the chain stops here.
			if err := addAdditionalContexts(mctx, a, e); err != nil && a.IgnoreErrors != trueStr {
				break
			}
			err := runAction(mctx, i, a, e)
			if err != nil && a.IgnoreErrors != trueStr {
				break
			}
			if a.Continue == falseStr || a.Continue != trueStr && !ListDefaultActionners().FindActionner(a.GetActionner()).Information().Continue {
				break
			}
		}

		if i.Continue == falseStr {
			break
		}
	}
}
