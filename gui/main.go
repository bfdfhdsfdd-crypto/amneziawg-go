package main

import (
	"embed"
	"log"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/diag"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var appIcon []byte

func init() {
	application.RegisterEvent[Status]("status")
	application.RegisterEvent[LogEntry]("log")
	application.RegisterEvent[bool]("windowMaximized")
}

func main() {
	defer diag.Guard("main")
	diag.Trace("app", "GUI 启动")
	service := &AppService{}
	app := application.New(application.Options{
		Name:        "AmneziaWG Split",
		Description: "AmneziaWG GUI with process and country split tunneling",
		Icon:        appIcon,
		Services: []application.Service{
			application.NewService(service),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})
	service.app = app

	go func() {
		defer diag.Guard("status-ticker")
		for {
			time.Sleep(time.Second)
			service.emitStatus()
		}
	}()

	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "AmneziaWG Split",
		Width:            1100,
		Height:           720,
		MinWidth:         860,
		MinHeight:        560,
		Frameless:        true,
		BackgroundColour: application.NewRGB(15, 18, 26),
		URL:              "/",
	})
	service.win = win

	emitMax := func(max bool) {
		if service.app != nil {
			service.app.Event.Emit("windowMaximized", max)
		}
	}
	win.OnWindowEvent(events.Common.WindowMaximise, func(_ *application.WindowEvent) { emitMax(true) })
	win.OnWindowEvent(events.Common.WindowUnMaximise, func(_ *application.WindowEvent) { emitMax(false) })
	win.OnWindowEvent(events.Common.WindowClosing, func(_ *application.WindowEvent) {
		defer diag.Guard("WindowClosing")
		_ = service.Disconnect()
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
