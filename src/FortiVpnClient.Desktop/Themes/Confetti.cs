using System;
using System.Collections.Generic;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Media;
using Avalonia.Threading;
using FortiVpnClient.Core.Theming;

namespace FortiVpnClient.Desktop.Themes;

// Confettis du carnaval, posés sur un Canvas en surimpression (comme la neige de Noël, mais multicolore
// et pilotable). Petits rectangles colorés qui tombent, se balancent et tournent sur eux-mêmes ; ils
// repassent en haut quand ils sortent. Non cliquables, légers (~24 à 80 pièces selon la taille, 25 images/s).
// Start() sème et démarre l'animation ; Stop() l'arrête et vide le Canvas. Ne démarre pas tout seul :
// le mode carnaval est activable, c'est MainWindow qui appelle Start/Stop.
public sealed class Confetti
{
    private sealed class Piece
    {
        public Rectangle Shape = null!;
        public RotateTransform Rotate = null!;
        public double X, Y, Speed, Drift, Phase, Size, Angle, Spin;
    }

    private readonly Canvas _canvas;
    private readonly List<Piece> _pieces = new();
    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new();
    private DateTime _last;

    public Confetti(Canvas canvas)
    {
        _canvas = canvas;
        _timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(40) };
        _timer.Tick += Tick;
        // Re-semer si la fenêtre change de taille, mais seulement pendant que l'animation tourne.
        _canvas.SizeChanged += (_, _) => { if (_timer.IsEnabled) Seed(); };
    }

    public void Start()
    {
        _canvas.IsVisible = true;
        Seed();
        if (_timer.IsEnabled) return;
        _last = DateTime.Now;
        _timer.Start();
    }

    public void Stop()
    {
        _timer.Stop();
        _pieces.Clear();
        _canvas.Children.Clear();
        _canvas.IsVisible = false;
    }

    private void Seed()
    {
        double w = _canvas.Bounds.Width, h = _canvas.Bounds.Height;
        if (w < 1 || h < 1) return;

        int target = Math.Clamp((int)(w * h / 14000), 24, 80);
        while (_pieces.Count < target)
        {
            var p = NewPiece(w, h);
            _pieces.Add(p);
            _canvas.Children.Add(p.Shape);
        }
        while (_pieces.Count > target)
        {
            var p = _pieces[^1];
            _pieces.RemoveAt(_pieces.Count - 1);
            _canvas.Children.Remove(p.Shape);
        }
    }

    private Piece NewPiece(double w, double h)
    {
        double size = 4 + _rng.NextDouble() * 5;              // 4 à 9 px
        var color = Color.Parse(CarnivalColors.Confetti[_rng.Next(CarnivalColors.Confetti.Length)]);
        var rotate = new RotateTransform(_rng.NextDouble() * 360);
        var shape = new Rectangle
        {
            Width = size,
            Height = size,
            Fill = new SolidColorBrush(color),
            Opacity = 0.65 + _rng.NextDouble() * 0.35,
            IsHitTestVisible = false,
            RenderTransform = rotate,
            RenderTransformOrigin = Avalonia.RelativePoint.Center
        };
        var p = new Piece
        {
            Shape = shape,
            Rotate = rotate,
            Size = size,
            X = _rng.NextDouble() * w,
            Y = _rng.NextDouble() * h,
            Speed = 26 + _rng.NextDouble() * 44,             // px/s (un peu plus vif que la neige)
            Drift = 10 + _rng.NextDouble() * 20,
            Phase = _rng.NextDouble() * Math.PI * 2,
            Angle = rotate.Angle,
            Spin = 90 + _rng.NextDouble() * 180              // degrés/s
        };
        Canvas.SetLeft(shape, p.X);
        Canvas.SetTop(shape, p.Y);
        return p;
    }

    private void Tick(object? sender, EventArgs e)
    {
        var now = DateTime.Now;
        double dt = (now - _last).TotalSeconds;
        _last = now;
        if (dt <= 0 || dt > 0.5) dt = 0.04;

        double w = _canvas.Bounds.Width, h = _canvas.Bounds.Height;
        if (w < 1 || h < 1) return;

        foreach (var p in _pieces)
        {
            p.Y += p.Speed * dt;
            p.Phase += dt;
            p.X += Math.Sin(p.Phase) * p.Drift * dt;
            p.Angle += p.Spin * dt;

            if (p.Y > h + p.Size)
            {
                p.Y = -p.Size;
                p.X = _rng.NextDouble() * w;
            }
            if (p.X < -p.Size) p.X = w + p.Size;
            else if (p.X > w + p.Size) p.X = -p.Size;

            p.Rotate.Angle = p.Angle;
            Canvas.SetLeft(p.Shape, p.X);
            Canvas.SetTop(p.Shape, p.Y);
        }
    }
}
