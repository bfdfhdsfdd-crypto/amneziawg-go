package main

import (
	_ "embed"
	"log"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/fluidui/window"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/diag"
)

//go:embed build/appicon.png
var appIcon []byte

func main() {
	defer diag.Guard("main")
	diag.Trace("app", "GUI 启动")
	app := application.New(application.Options{
		Name:        "AmneziaWG Split",
		Description: "AmneziaWG GUI with process and country split tunneling",
		Icon:        appIcon,
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})
	service := newAppService(app)
	state := newUIState(service, app)

	app.Event.On("status", func(e *application.CustomEvent) {
		if st, ok := e.Data.(Status); ok {
			state.onStatus(st)
		}
	})
	app.Event.On("log", func(e *application.CustomEvent) {
		if entry, ok := e.Data.(LogEntry); ok {
			state.onLog(entry)
		}
	})

	go func() {
		defer diag.Guard("status-ticker")
		for {
			time.Sleep(time.Second)
			service.emitStatus()
		}
	}()

	win := app.Window.NewFluidUIWindow(application.FluidUIWindowOptions{
		Title:     "AmneziaWG Split",
		Width:     1100,
		Height:    720,
		MinWidth:  860,
		MinHeight: 560,
		Content:   window.Retained(state.newView),
	})
	service.win = win

	win.OnWindowEvent(events.Common.WindowClosing, func(_ *application.WindowEvent) {
		defer diag.Guard("WindowClosing")
		_ = service.Disconnect()
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
